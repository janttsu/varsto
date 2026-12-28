# Handover

State of the project for whoever (or whatever) picks it up next. Keep this
file current in every pull request that changes the state it describes.
English only, no personal data, no secrets.

## State on 2026-12-28

This file was not kept current between 2026-12-15 and this entry. For that time the CHANGELOG and the merged pull requests are the record; in short (2026-12-15 to 2026-12-24): devices that join during a long upload become peers at once (#233), relied-on copies are checked before any removal (#234), commands wait for a busy service (#235), file browsing (#236, #237), unlock at boot on Linux (#238), a quieter idle service (#239), Danish (#240, #244), website wording and fixes (#241, #242, #245), build id in daily builds (#243, #252), overview presentation (#246), one service per device directory (#247), a published version always has its data (#248), fsck exit codes and pairing grants only after the joiner is in (#249), the changed folder syncs first and hung peers are not waited for (#250), `varsto sync` goes through the running service (#253).

`main` is at #253. The newest daily build was published on 2026-12-23 and does not contain #253.

Open pull requests, none reviewed or merged (failing checks as of 2026-12-28):

- #256: a storage is changed only by its own vault; missing packs are noticed within a day (iOS check fails).
- #255: repair marks, start line and poll logging, Android notification (both Windows checks fail).
- #254: one-line Clippy 1.101 fix, also part of #255 and #256 (both Windows checks fail).
- #251: each vault record is read once (Linux and macOS checks fail).

**Data loss hazard until #256 is merged and every device runs it:** two vaults must not use the same storage. A device of an old vault that still reaches a storage reused by a new vault deletes the packs it does not know after 48 hours, without logging them, while the new vault's status still counts those copies. Give each vault its own bucket or directory and its own credentials.

Known and not yet covered by any pull request: `repair` reads every pack before it restores anything, prints no progress and holds the device directory so the background service cannot sync; the synchronous `/api/sync` (the sync button, "Sync now" on macOS) has the gap #253 closed for the command; abandoned multipart uploads are never aborted; a device reports packs of folders it cannot reach as unrepairable; the CI toolchain is not pinned.

## Deleting a removed storage's data (`fix/cli-busy-wait`, 2026-12-15)

`remove_storage(delete_data)` runs `Engine::ensure_copies_elsewhere` (the removal plan's items through `DrainItem::recheck`, as a drain) before the storage is retired; no force option exists. Removal without deleting data is unchanged and does not check. Records and manifests on the storage are not checked. Test: `copies_checked::a_storage_is_not_emptied_without_checked_copies_elsewhere`.

## Two names of one storage (`fix/cli-busy-wait`, 2026-12-15)

`remove_storage(delete_data)` (`Engine::ensure_only_name`) refuses such a name (it deleted the only copy), also while any other storage has neither a readable nor a cached identity (fails closed); `Engine::other_name_of` (identity or location): `records_blocker` keeps its drain from ending as "drained" (the ledger may claim the packs only under the other name). `copies_checked::a_second_name_for_the_same_directory_is_not_another_copy` covers claims under either name and both. Why the old test varied: the two writers share the block locator, so the second one may find the first one's pack in the shared directory and claim nothing under its own name (reproduced under load: only "local" claimed). Open: GC, repair and moves were not checked for aliases beyond their existing refusals.

## Commands and a busy service (`fix/cli-busy-wait`, 2026-12-15)

A command asks again for up to 30 s when the service answers its "busy" 503 (`service::retry_busy`, in `http_call_within`, so every `http_get`/`http_post` caller; a shorter request wait bounds it). The tray and the `status`/`counters` probes stay single-shot (`http_call_once`). The error keeps the `service answered` prefix that callers match. `serve_read`: a read with a fallback (`/api/folders`, disk-kept answers) that turns out to be missing now waits `BUSY_WAIT` like any read instead of answering 503 after `FRESH_WAIT` (the macOS `analysis_cli` `search` failure: the engine came back between the two looks). Open: cached reads do not count as waiting requests, so a round does not stop for them; during a long upload a read with nothing kept still ends in "busy".

## Copies checked before removals (`fix/drain-verify`, 2026-12-14)

A real-machine test lost data: a drain dropped the local packs because the ledger said the server held them, though the server had lost them. Now every removal checks the copies it relies on right before it removes: `storages3::confirm` (`Check::{Length, Hash, Presence}`, `Relied::{Block, Pack}`, `block_on`), engine side `engine/copy_checks.rs` (`copy_check` per storage: cold = presence, `StorageSettings::untrusted` = hash, else length; `check_copy`, `check_any_copy`, `set_storage_untrusted`). Wired into: drain plans (`DrainItem::relies_on`, checked in `run_drain_with` through `Sources::confirm`), moves (`PackAction::*::elsewhere`, checked in the runner with `MoveOptions::check`; data, staged and trash moves), `free_file` and `free_cached` (message `free_refusal`), block cache GC, import `stored_problem` (every policy-counted copy), GoPro camera deletion, torrent completion, and `gc3::collect::write_packs` (read-back before old packs go; GC rewrite/compaction and repair). Not covered (no copy counted): transferrer emptying (devices' held flags), deletions of copies recorded as dropped or found corrupt. CLI `varsto storage untrusted <name> [--off]`; `server invite` marks its storage untrusted. Tests: `crates/varsto-core/tests/copies_checked.rs` (the reported case: lost and changed copies, drain and free refused then allowed once the copies are back; encrypted-cache free; import source cleanup), `storages3::tests::a_drain_keeps_a_pack_whose_other_copy_vanished_behind_its_back` (missing, short, hash-mismatched, uncheckable), `a_move_checks_blocks_the_destination_holds_in_other_packs` (Rebuild), `a_whole_pack_whose_blocks_the_destination_holds_elsewhere_waits_for_them_to_check_out` (Whole without copy), `gc3::tests::a_rewrite_whose_new_pack_does_not_read_back_drops_nothing`, and `untrusted_server.rs` asserts the invite marks the storage. GoPro and torrent source removal use the same `check_any_copy` but have no test of their own yet. Import cleanup counts toward the policy only copies checked on storages this device has. A drain rechecks right before each drop (`DrainItem::recheck` with `needs_after`, `copy_places`): copies that cannot be checked are left out and only confirmed ones count against the rules (at least one); `Sources::same` / `Engine::place_key` collapse two names of one place (identity, else location) and never let the draining storage's alias confirm itself; `Checker::removing_from` refuses such an alias too; data moves between two names of one place are refused. Tests: `a_drain_counts_the_copies_that_check_out_and_skips_those_it_cannot_check`, `a_second_name_of_the_draining_storage_never_confirms_its_own_copy`, `copies_checked::a_second_name_for_the_same_directory_is_not_another_copy`. Limits: a move still needs every destination copy it relies on to check out; cold storage is checked by presence only (no size from `exists`); vaults that ran `server invite` before this change need `varsto storage untrusted <name>` once.

## Untrusted server and replica hardening (`feature/untrusted-server`, 2026-12-14)

F-045 (`docs/spec/alpha-0-format.md`, "Untrusted replicas"). Ledger: `ledger3::scope::storage_allowed` (called in `LedgerView::apply_scoped_with`) binds replica events to `replica:<device hex>`, refuses `pack_stored` on a `replica:` name from anyone else and any `replica:` name from members and viewers; `independently_verified` no longer trusts a replica's own check. `storages3::safe_block_copies` (replica copies only when a full device verified them, which no device does today, so never) is used by drain (map-explained branch), move (`data_moves`), `free_file` and the block cache's `durably_stored`. Replicas: state in `<home>/replica/` with `replica.lock`; `refresh_replicas` only collects requests into `Core3::replica_requests`; `replica_list/approve/remove` and `replica_enrol` in `engine/storages3_ops.rs`; `ReplicaBody.removed` wins over enrolment; `Replica::init` refuses a target equal to the source or holding `vault/storage-id.json`; `replicate` no longer copies the storage identity, leases or hidden names. Untrusted server: `engine/server_invite.rs` (`server_invite`, `server_join`, token `vsv1.` = base64url JSON, a bearer secret, redacted in logs), CLI `varsto server invite|join`, `varsto replica list|approve|remove`, `replica init --source-storage`; `replica token` prints only the token on stdout. Service: `replica_service.rs` thread (round after each sync and every 5 min, no engine lock, also locked), `GET /api/replica/local` (engine-free), `GET /api/replicas`, `POST /api/replicas/approve|remove`; UI in the Sharing page's replica card (3 new strings in the five languages). Tests: `crates/varsto-core/tests/untrusted_server.rs` (laptop + cloud-only desktop + server, two-way, no plaintext or key of the private folder on the server), `crates/varsto-cli/tests/server_cli.rs`, `ledger3::tests::scope_refusals_per_role` and `a_replica_copy_is_confirmed_only_by_a_device_of_the_vault`, `storages3::tests::a_drain_does_not_drop_the_last_real_copy_on_a_replica_claim_alone`. Lab: `untrusted-server` (copies the host's rclone to the laptop for sftp; not run yet). Members (same PR): `LedgerView::finish_in_place` refuses a member's `pack_dropped` on a place a device of the vault claimed or checked, records `PackPlace::{member, full_at}` and `LedgerView::members_seen`; `PackCopy::by_full`/`BlockCopy::by_full` (a vault device stands behind the place after its newest drop) gate `safe_block_copies`, which free, block cache, drain, move (`missing`), data moves, backups, imports, GoPro and torrent source removal use; a member's check is not independent (`ledger3::tests::a_member_cannot_cancel_or_stand_in_for_a_copy_of_the_vault`, `storages3::tests::a_members_claim_alone_never_lets_a_real_copy_go`). A member device's own claims therefore never count for its own free or cache eviction. Open: no per-replica key in the token (all replicas share the replica key; approval and name binding carry the trust); policy and where-data views still count member-only and replica places as copies (no deletion follows from them); the format-2 `ledger.rs` keeps its old rule (unused by format 3).

## Refusing an alpha.16/alpha.17 vault (`fix/old-records-format-refusal`, 2026-12-10)

alpha.17 has auto-update on (Windows installs silently) and accepts the next release, but its vault keeps storage layout 3 while its records are format 3, so `format_mismatch` never fires. New `varsto_core::old_records`: `home_records_format(home)` reads, without the passphrase and without writing, the `format` field (the byte after the `VSR3` magic, `peek_format`) of the first record in `ledger/<own device>/`, else `ledger/view.rec`, else the length of the own key in `devices.json` (32 + 1952 bytes = ML-DSA-65 = format 3). `refuse_old_home` is called in `Engine::open_inner` right after the layout check (before Argon2) and in the CLI's `open_engine` before the passphrase prompt; `Engine::join` reads the first `vault/devices/*.rec` on the storage (`storage_records_format`) and refuses with `old_records_storage_message`. The service (`service.rs`) logs the message at start, does not unlock with the stored passphrase, and skips `wipe_encrypted_folders_locked` and `clear_exports` on such a home (nothing is deleted); it keeps running locked. `/api/state` carries `old_format` (the message); the web UI (desktop, Android, iOS) shows it instead of the unlock form with a "Start over with a new vault…" button (`/api/reset`), the tray and the macOS menu bar say "Older vault: this version cannot open it; open Varsto" and macOS does not prompt for the passphrase. Strings in fi/sv/de/es/ru. `FORMAT_VERSION` stays 3. Tests: `crates/varsto-core/tests/old_records.rs` (records rewritten to format 3 and an ML-DSA-65-sized key: message, same for a wrong passphrase, no file changed; join refused, storage unchanged). Lab: `upgrade-from-alpha-17` (released alpha.17 binary; not yet run in the lab). The alpha.17 updater shows only "Varsto X is out (you have Y)": its `Check` reads `_version` and the archive names of `manifest.json`, nothing else; see the PR for what the release can do about it.

## Rendezvous hardening (`rendezvous-hardening`, 2026-12-10)

Server only, protocol 3, no `VERSION` change. `http.rs`: `StreamState` keeps the open answers per address (`by_key`) and per IPv4 /24 or IPv6 /48 (`by_group`, the id is `registry::Source` level 1; `group_of`) as `Holders` (ids by age plus a `(count, holder)` set), and per group its addresses by count (`addrs_of_group`), all updated in `hold`/`close` only. `make_way` calls `preempt` when the total (`lookup_streams_max`) is full: the oldest answer of the largest group goes when the asker's group plus one is still smaller, else the oldest of the largest address in the asker's own group, no fair time, still within `GIVE_WAY_MAX`; the bytes limit is unchanged (oldest with fair time). `registry.rs`: peer and pairing slots are counted per `Source` group (`peer_groups`, in `attach`/`detach`, `charged` = `max(len, PEER_FLOOR)`), shares `PEER_GROUP_SHARE` (80/160/320 MiB); a rewrite that does not fit the new address stays charged to its old `src` if it does not grow, growth needs room. `selftest::post_from` sends `X-Forwarded-For` (the load test gives each tag its own /24). Measured blob of `publish_peer_at` with a real engine: 70 448 bytes with 2 or 18 addresses listed (padding class). Remaining limits: `docs/rendezvous.md` memory section, items (1)-(3).

## Format labels (`chore/format-labels`, 2026-12-08)

Two numbers, not one: `varsto_core::FORMAT_VERSION` (3) is the storage layout (`"format_version"` in `vault.json` and `vault/meta.json`, part of the AAD in `crypto.rs`); `varsto_core::record::FORMAT` (4) is the signed record format (ML-DSA-87 + Ed25519, ML-KEM-1024 + X25519). `varsto status` now prints `storage layout 3 records format 4` (`status_head` in `main.rs`). Do not change `FORMAT_VERSION` to make the labels match: that is a breaking change of every vault. A format-3 record vault is refused with "storage format 3, not 4". Explained in `docs/spec/format-versions.md`, "Two numbers".

## Storage approval follow-ups (`fix/storage-approval-words`, 2026-12-07)

The expected words of an incoming storage request never leave the engine: not in `storage.request` (id, device, storage, can_send, expires_utc only), not in the overview, not in approve/deny results. Incoming requests are keyed by (device, id): `GrantState::was_answered(device, id)`, `announced` and the new local `first_seen` use `<device>/<id>`; `find_incoming` takes `<id>`, a prefix, or `<device>/<id>` and refuses an id several devices published. A request counts as expired when its `created_utc` is outside [now - 24 h - 5 min, now + 10 min] or `first_seen + 24 h + 5 min` has passed (`first_seen` is local state in `storage-grants.json`, no record format change). Test hook `Engine::republish_own_requests_for_tests` plays a modified client. Not done: the request words do not cover `created_utc`/`expires_utc`, so a record format change (a signed or hashed lifetime) would be the stronger fix; left alone on purpose. `first_seen` is capped at 512 entries, oldest dropped, so a very old id could in theory get a fresh day after that.

## Branch `feat/letters-any-user` (2026-12-03)

Work package 6 of the crypto plan (spec section 93, `docs/api-letters.md`), stacked on `feat/format4-core` (#186), `feat/pairing-rendezvous-hybrid` (#187) and `feat/device-key-rotation` (#190): retarget the PR to `main` once those merge. Does not depend on the transport package.

- Core: `contacts.rs` (card, short code `vcc1.`, six words), `letterbox.rs` (everything stateful: contacts, letters, quarantine, outbox, pickup `cycle`, `craft` helpers for tests, state in `state/letterbox.json` and `state/letterbox-out/`), `sanitize.rs` (the receiver's HTML allow-list), `letterapi.rs` (the routes, shared by the service and the direct CLI path, `Hooks` supplies the identity), `engine/letters.rs` (`letter_identity`). `messages.rs` `LetterBody.format`.
- Rendezvous: slot kinds `card`, `letter_intro`, `letter` in `rendezvous/proto.rs`, tag binding `bound_tag`, per-kind caps, the server's global letter cap (`--max-letter-bytes`) and arrival-order eviction in `registry.rs` (see the second review below).
- CLI/service: `letters_cmd.rs` (`contact`, `letter`; without a service the command runs the API handler itself and delivers at once), `letters_service.rs` (engine-free routes, cached `Identity` snapshot because the state may be busy, worker thread on the 180 s cycle, `letters.changed` event). UI: Contacts page (`ui/index.html`, `app.js`, strings in the five `i18n/*.json`).
- Deviations from the plan: separate Kinds instead of one kind with two cap sets; the intro is a compact custom blob, not a SignedRecord; "stranger cannot fill a tag" is done by binding the tag to the owner key hash; intro tag cap 32 (not 8) with FIFO eviction; no rotation chain for cards (a changed card needs the words compared again).
- Tests: `crates/varsto-rendezvous/tests/letters.rs` (10), `crates/varsto-cli/tests/letters_cli.rs` (about 90 s: engine starts with 256 MiB Argon2id), unit tests in the new modules.
- Review fixes: `Card.proofs` (per-device proof of possession, engine card lists only this device), revoked devices excluded, `accepts_update` refuses a changed device set, rendezvous registry keyed `(Kind, Tag)` with `put_from` source quotas, `Book.invalid` list, quarantine per-key cap and `flagged` (`quarantine keep`), `letters_cmd::clean` for terminal output.
- Second review (2026-12-07, spec 93.9): rendezvous protocol `VERSION` 3, breaking for every older client and server (deploy the server and the clients together). `Lookup`, `DeleteSlot`, `Claim` and the control messages carry the kind, nothing answers for a tag without one (`Registry::owner/exists/delete/lookup`, `Hub::holder/may_reach` take a `Kind`; `RvClient::lookup(kind, tag)`, `Control::claim(kind, ..)`). `registry.rs` was rewritten around two pools (`Pool::Card`, `Pool::Letter`, `PoolLimits::for_cap`), a server-side arrival counter for every order, `Source` groups (IPv4 address and /24; IPv6 /64, /48, /32) and `make_room` (refusal `ErrorCode::Full`, HTTP 507, with everything put back; its full-pool rule was changed in the third round below). The put handler verifies before it spends the tag budget; `--rate-tag-lookup` is gone; `--trusted-proxy` and `--max-card-bytes` are new; the server refuses to start on loopback with `--no-trust-proxy`. `letterbox.rs`: `SEEN_LETTERS_MAX`, `SEEN_OTHER_MAX`, `RECV_MAX`. The deployed server must run behind a proxy it trusts (or directly on a public address), or all clients are one source and share one quota.
- Third round (2026-12-07, after the re-review of the above; spec 93.8-93.10): the full-pool rule is now strict, by the owner's decision: a put evicts only the writing owner's own slots (owner share, group share, full pool by bytes or slots), otherwise `full`; the "biggest group pays" code and its ranked sets are gone, and with them the slot-count pre-check. Budgets of a tag are per kind (`limits::tag_key`: put, punch/relay requests, relay sessions per tag, relay bytes). `client_ip` reads the last entry of the last `X-Forwarded-For` line and counts an unreadable one as `0.0.0.0`; the handlers read `v` before the body. The blob is copied before the registry lock (`put_prepared`). `--max-bytes` defaults to 512 MiB so the three memories sum to 768 MiB under the unit's `MemoryMax=1536M`; the `stats` log line shows the pools. Client (`letterbox.rs`): a failed put of the card, a letter or an intro keeps its reason (`last_error`: `full`, `rate_limited`, `unreachable`, ...) and backs off (`retry_after`: 3 min doubling to 1 h; `sync --force` tries now); the views, the CLI and the Contacts page show it (eight new strings in all five languages); a pass makes at most `LOOKUPS_PER_PASS` lookups besides the own intro tag and takes turns (`lookup_cursor`), and paces itself when a server answers `rate_limited`. `ops/rendezvous/deploy.sh` stops before the restart when the env file sets `VARSTO_RV_NO_TRUST_PROXY` on loopback.
- Fourth round (2026-12-07): the lookup loop is `run_lookups` (40 requests a pass; a server that keeps answering `rate_limited` is left alone for the cycle and passed over without holding the turn or the pass), a contact's card is stamped `last_refresh` in `apply` only when its lookup was answered, `waits()` treats a `next_try` beyond `RETRY_MAX_SECS` as due; `forwarded_for` parses only the last entry as bytes; a lookup answer is fed by a task that gives up after 30 s without a reader; `deploy.sh` checks the env file in force before it copies anything (also without `VARSTO_RV_LISTEN`, and not for a false value); `check_counts` recomputes owners and groups.
- Eighth round (2026-12-08, spec 93.8 and 93.10): `StreamState::make_way` no longer looks at every open answer: it keeps the open answers of each address by age (`by_key`), works out what ending an answer frees from the holder counts of that answer's own blobs, ends at most `GIVE_WAY_MAX` (4) answers per request, and `Config::lookup_streams_max` (1024; twice that for answers without blobs) caps the answers in all. `StreamState.steps` counts the blobs looked at; a unit test holds it equal for 500 and 4000 open answers. Client: `RvError::Slow` (bytes still arriving when the call's time was up) is `Ask::TooSlow`; the second one from a server in a cycle (`TOO_SLOW_MAX`, `Stops.too_slow`) puts the server in `Stops.down`.
- Seventh round (2026-12-08, spec 93.8 and 93.10): `http::Streams` counts a blob once by the identity of its `Arc` (`StreamState.blobs`; each `OpenAnswer` keeps clones of its blobs so the addresses stay theirs) and, over a limit, ends the answers longest on their way that have had `Config::lookup_fair_time` (10 s) when that makes room (`make_way`; the task is told through a `Notify` and `feed_lookup` selects on it). `client::body_error` reads the body piece by piece: bytes still arriving when the call's time is up is `RvError::Answer` (the tag's trouble), no bytes for 5 s is `Stalled`. A failed lookup of the own intro tag is not repeated in the later passes of a cycle (`Stops.failed_fixed`); a delete without an answer puts its server in `Stops.down`. The web interface has the two `broken_answer` strings in all five translation files. Known limits of the put order are listed in spec 93.10.
- Sixth round (2026-12-08, spec 93.8 and 93.10; meant to be the last, the rest is in the spec's known limits): `RvError` has three failures without a code: `Transport` (no answer), `Stalled` (the body broke off; `answer()` in `client.rs`), `Answer` (a whole answer not understood, also a lookup answered with another kind). `server_fault()` is the first two; `letterbox::asked` maps a lookup result to `Ask` (never an error to an empty answer) and `put_at` stops a server for the cycle on any put error without a code. `why()` gives `unreachable` only for `Transport` and `broken_answer` for the other two (growing wait). A pass now puts the card, then the receipts (`RECEIPT_TIME_SECS` 10 together), then the outbox in `put_order` (one put per server in rounds, first server by `Book.put_turn`; `PUT_TIME_SECS` 30 wall, `SERVER_PUT_SECS` 10 per server), then looks up. `Stops` keeps the time (`put_spent`, `receipt_spent`, `cut_puts`, `cut_all`) and builds the note; only `cut_all` skips the later passes. Server: `Streams` also counts the blob bytes all open answers hold (`Config::lookup_held_bytes`, 128 MiB; no command-line option); the handler takes the snapshot first and then asks for the place. The CLI has a text for `broken_answer` (the web interface got its own in the seventh round).
- Fifth round (2026-12-07, spec 93.8 and 93.10; superseded in part by the sixth): `run_lookups` was reworked, because the single rotating cursor of the fourth round kept a server that answers a few lookups and then refuses on the same tags for ever. Now the turn-takers are grouped by server, each server has its own place (`Book.lookup_cursors`, a map by URL, plus `lookup_server` for which server is first), and a place moves on only past tags that were asked for. `Ask::Slow` (still `rate_limited` after a wait) stops the server for the cycle (`Stops.slow`) and leaves its place at the tag that was refused; `Ask::Unreachable` (no answer at all: `RvError::no_answer`) stops it too (`Stops.down`) but the tag has had its turn; `Ask::Refused` (another refusal, or the new `RvError::Answer`: an answer that broke off or does not parse) is the tag's trouble and the server is asked on. Puts go through `put_at` in `cycle_inner`: a transport error puts the server in `Stops.down` and its later puts are recorded as `unreachable` without a request. `Stops.deadline` is set once per cycle (`CYCLE_TIME_SECS` = 60; `put_deadline` at half of it, so lookups keep their share): after it no request is started (deletes included), puts that were not tried are left untouched (`Done.put_skipped`), `CycleReport.late` is set and the note is the first of `errors`. A contact's card lookup that failed gets `refresh_fails`/`refresh_next` (`wait_after`, as puts). The network results travel to `apply` as one `Done`. Server: `http::feed_lookup` (which holds the answer's `StreamGuard`) ends an answer after `Config::lookup_stall` (30 s per chunk) or `lookup_time` (120 s in all), and `http::Streams` allows `lookup_streams_per_ip` (8) answers on their way per address key, else `rate_limited`; the three are `Config` fields without command-line options. `--no-trust-proxy` and `--no-relay` read their environment values with clap's `FalseyValueParser` (the list `deploy.sh` uses; it now also strips `\r`). CLI notes are printed on one line (`letters_cmd::clean_line`); the service's debug log uses its own `log_line` (`letters_service.rs` is also compiled into `varsto-ffi`, which has no `letters_cmd`). Not done: a test of the 120 s limit over a real socket (the limit and the release of the place are tested on a paused clock against `feed_lookup`, the handler's refusal through a test with a cap of 0); names in lists still go through `clean`, which keeps newlines.
- Open after the second review (spec 93.8): a squatter inside the shares (eight IPv4 /24s or four IPv6 /32s) can keep a pool full and newcomers out for as long as it renews its slots; people behind one address or network share a quota; a full intro tag gives up its first arrival; within one kind a tag's budgets can still be spent by anyone who writes under the tag (as before); seen intros are forgotten after about 2000 more; the owner-in-group search under the lock is linear. Also: a contact keeps sealing to the card of a device that was removed later, until the person hands out a new code (no vault-signed card, no withdrawal); a contact's card names the server this device then talks to (outbound requests to a host the contact chose); the card pool default (128 MiB) is a hard cap of about 8000 cards, then `full`; the site's copy of the spec (`website/public/docs`) is not rebuilt on this branch; a multi-device card above 16 KiB counts for its real size. The client reports `full` and backs off (third round).
- Not verified: Android/iOS builds, a real public rendezvous server, the Contacts page in a browser (JS syntax checked, strings covered by `interface_translations_cover_the_page`, no screenshot).

## Branch `feat/share-storage` (2026-12-03)

Phases 1 and 2 of `docs/plans/share-storage-to-devices.md` (the owner's
decisions are in its section 0 and override the rest): giving an S3 storage
to another device, started from either side, approved by typing the six words
the asking device shows (the approving side is never served the expected
words; the engine compares them with `words_match`, as pairing does). Core: `storage_share.rs` (wire types, words, sealing,
`sendable_spec`, state files, views) and `engine/storage_share.rs` (all
operations, `storage_share_round` after `pull_messages` in every sync round,
grant application). New record kinds 40 `storage-request` (registry key,
newest seq wins) and 41 `storage-grant` (`kem:<recipient>` key, one record
per grant). CLI `varsto storage share|request|requests|approve|deny|cancel|accept|decline`
(`crates/varsto-cli/src/storage_share.rs`), local API `/api/storage/share...`
in `desktop.rs`, service watcher `watch_storage_requests`, UI cards and
dialogs in `ui/app.js`. Tests: `crates/varsto-core/tests/storage_share.rs`
(two in-process devices over `rclone serve s3`, skipped without rclone: both
start directions, wrong words, expiry, one use, wrong bucket identity,
organization rules, removed device) and
`crates/varsto-cli/tests/storage_share_cli.rs`. Not done: phase 3 (refresh of
a rotated secret has the engine path and `--refresh`, no UI polish); the
Android app only gets the shared web UI and was not built or run here.

## Branch `feat/android-updater` (2026-12-02)

Android updates itself: `crates/varsto-cli/src/apk_update.rs` (service side:
looks, downloads to `exports/updates`, verifies, reports; never installs),
`apps/android/.../AppUpdater.kt` (installs through PackageInstaller after its own
checks), UI in Settings, Updates. Channel is the user's choice (`update-channel-choice`):
release (signed manifest + GitHub cross-check, `varsto-<v>-android.apk`) or daily (newer of the
daily list `varsto-daily-android-debug.apk` and the fast list `varsto-fast-android-arm64.apk`,
both daily key, trusted comment `channel:daily|fast`). The daily APK is the release-signed build
(same cert), so it installs over releases. The fast pre-release comes from PR #172 and may not exist yet
(a missing fast list is not an error). Android has no curl: `update.rs` `Curl` uses ureq there.
Installed build identity: SHA-256 of the installed APK (`VARSTO_APK_PATH`, set by VarstoService).
Not built or run here: all Kotlin (no SDK), so CI is the first compile; needs a real-device test of
the install session, the confirmation dialog, `UPDATE_PACKAGES_WITHOUT_USER_ACTION`, the notification
button and the service restart after `MY_PACKAGE_REPLACED` (a dataSync foreground service started from a
receiver on Android 14/15). Rust: 16 unit tests in `apk_update.rs`. Lab run `VARSTO_ANDROID_UPDATER=1`
exercises the routes on a desktop. Known gap: the installed build is unknown after a release/sideload
install, so a stale daily list may be offered; the app then shows "older" and refuses.

## Branch `feat/credential-warning-all-devices` (2026-12-03)

Phase 0 of `docs/plans/share-storage-to-devices.md`: the removal warning for
every device. `Engine::note_remote_revocations` (called at the end of
`refresh_members`) marks `config.credential_rotation` for every S3 storage
the first time it sees a removed device it has not seen before
(`config.revocations_seen`; `None` at the first look: baseline, no mark).
`revoke_device` marks the same way and records its targets as seen so the
mark is not set again after the user cleared it. Directories, pools and
rclone remotes are never marked. `POST /api/storage/mark-rotated {name}`
and the banner/row button on the Storages page; three new strings in all
five dictionaries. Test: `tests/revocation.rs` (needs `rclone serve s3`, else
skipped; `tests/common/s3server.rs`).

## Branch `feat/folder-network-rules` (2026-12-03)

A folder's network rule is two choices, and the Android service is pinned to
the Wi-Fi. User guide `docs/battery-and-mobile-data.md`, spec section 87.

- `FolderNetwork` is now `{mobile: bool, wifi: Any | Only(names) | Except(names)}`
  (`conditions.rs`); `FolderNetwork::Any` and `::WifiOnly` are consts, so call
  sites are unchanged; old stored values (`"any"`, `"wifi-only"`,
  `{"ssids": [..]}`) still read. Text form for the command line
  (`any`, `wifi`, `ssid:a,b`, `any;except=a,b`, backslash escapes), arrays for
  the API and the page (`RuleEdit` merges parts onto the rule in force).
  `decide`: mobile off and on mobile data or a metered network waits (`wifi`);
  then the names, for Wi-Fi only; an unknown name waits (`ssid`) for both
  lists; an allow-list waits on Ethernet. Upkeep and Check now wait on a
  metered network on a computer too.
- A change of Wi-Fi name, network or metered flag sets `round_due`.
- Checks the service starts (`CheckGate`, thread-local, put up around the
  verify/scrub/repair steps in `run_upkeep`) stop between results in
  `parverify::run_ordered`, `scrub3::scrub_packs` and the repair queue; the
  sweeps are not marked done on an early stop. A person's run has no gate.
  `Pool::verify_disk`/`verify_objects` are not reachable from a gated step
  (only `disk check` and disk insertion call them); if that changes, guard
  `last_verified_utc` on the handed count.
- `netbind.rs`: the service is a child process of the app, so the app's
  `bindProcessToNetwork` does not reach it. The app posts `net_handle`; the
  service calls `android_setprocnetwork` / `android_setsocknetwork` (dlopen of
  `libandroid.so`; the QUIC socket follows through `netbind::follow`, and is
  cleared with network 0 when the pin goes). A failed bind makes the posted
  conditions cellular/metered (`DeviceConditions::pin_failed`); release is
  after the new conditions are posted; a service that hears nothing for 20
  minutes lets go. Kept-alive S3 connections (ureq: idle 15 s) and requests in
  flight stay on the network they started on.
- Android: `Conditions.kt` picks a validated, non-VPN Wi-Fi (never under a
  VPN or on the camera link), reports it and its name, pins the service to it.
  The name needs `ACCESS_FINE_LOCATION`, asked only from the folder settings
  (`VarstoAndroid.requestWifiNameAccess`); the last name read is kept per
  network handle. Linux reads the name with `nmcli`.
- Not built locally (no Android SDK here; CI builds it) and not tried on a
  phone. To try: both radios up, Wi-Fi without validated internet, Wi-Fi
  dropped mid-sync, the name in the background and with location services off,
  `libandroid.so` from the exec'd service, loopback while bound.

## Branch `perf/yield-transfers` (2026-12-02)

Long syncs let other requests in between files. Spec section 94, entry in
`## Unreleased` / Changed of CHANGELOG.md.

- Core: `crates/varsto-core/src/yielding.rs`: process-wide probe told how
  long the run worked; thread-local run (`slice`), opt-in scopes
  `allowing`/`holding`, the clock starting at the first safe point,
  `progressed` (a file applied or read for upload, a pack dispatched, a
  folder synced; a stop before any pack went out flushes what is
  collected as a smaller pack) needed
  before a stop, sticky "stopping", `take_left_work`. Yield points:
  `upload_missing` before each file and each block (stop flag makes the
  writer threads drop queued batches as `UploadDone.skipped`,
  collected-but-unsent blocks are given back, packs in flight are waited
  for); `pull_folder` in the pending loop and the per-writer entries loop
  (not while fetched-ahead blocks wait), ending through `end_pull_early`
  without setting `last_seen` for that writer; `sync_folders` between
  folders. `Engine::sync` = one `sync_part` under `holding` (always
  complete). `SyncCursor` carries done folders, the synced count and the
  first failure across parts.
- Callers of pull/push/sync (audit): may stop early only in
  `sync_folders` (each folder's pull and push inside `allowing`, called by
  `sync_part` from `service::sync_handing_over`) and `desktop::upload`
  (`commit_staged`, `write_from_reader_sized` inside `allowing`; their
  `push_after_local`). Run to the end: `Engine::sync` (main.rs `sync` and
  `folder` commands, `desktop` `POST /api/sync`, `restic.rs`, tests);
  main.rs `push`/`pull` commands; under `holding` as well:
  `strongroom_ops` (pull and push before and after a conversion),
  `placement.rs` push, `trash.rs` restore push and pull, `history.rs`
  restore pushes, `imports.rs` pull; `push_after_local` from `write_file`,
  `create_file`, `commit_staged` and the block cache outside `upload`
  (no allowed scope around them).
- Service: `sync_handing_over` in `service.rs` runs the parts of one round
  with `desktop::requeue` between them (`add_part` keeps held counts once
  per folder; a failing later part keeps the earlier reports unless the
  device was removed). `desktop.rs`: `wait_for(Wait::Service | Request |
  Lock)` with a drop guard (`Waiting`); `REQUESTS_WAITING` counts only
  request waits of at least 5 s (`HANDOVER_MIN_WAIT`); `HOLDER` says who
  holds the engine; `others_waiting` is the probe (service: 4 s
  `SERVICE_SLICE` and a long request waiting, then `HANDOVER_SINCE` gives
  waiting requests up to 180 s more; request: such a request or the
  service waiting); `SERVICE_WAITING_SINCE` lists every waiting service
  job, aged only while a request holds the engine; after 10 s
  (`SERVICE_FIRST_AFTER`) the oldest goes before new requests.
- With `round_records` (PR #166, in main): `begin_records_round`/
  `end_records_round` in `service.rs` wrap the whole round, so every part of
  `sync_handing_over` (and its early returns) is inside one records round.
  `sync_handing_over` hands the engine back through `desktop::requeue`,
  which suspends the round's kept reads before the hand-over and resumes
  them after taking the engine again (not `clear_records_round`), so
  whoever has the engine in the gap neither sees nor adds kept reads.
- Not done: `cache_wanted` (block cache of a folder kept encrypted here),
  `finish_deferred_deletions`, `fill_placeholders`, scans and the upkeep
  steps have no yield point inside (folder or step boundaries only). The
  wait after a push stops is the packs being written (up to the upload
  budget on a slow link); aborting them would mean uploading them again.
  Tests: `crates/varsto-core/tests/yield_transfers.rs`,
  `crates/varsto-cli/tests/yield_cli.rs`. Not tried on a real phone.

## Branch `fix/offline-membership-p2p` (2026-12-02)

From real phone logs (travelling, full-tunnel VPN home): after one DNS
failure every sync failed in ~30 ms with "no storage could be reached to
read the membership: every storage is down or resting in this run", even
while the home device answered over peer-to-peer. In `## Unreleased` of
CHANGELOG.md; spec 77.8 ("Records through a peer", "Relay addresses") and
79.1.

- Root cause: with every storage resting none is opened, and
  `with_members3_reach` returned a plain `anyhow!` that
  `is_network_error` did not recognise, so `pull_ledger3` failed the sync.
  Now a typed `StorageDown`.
- Records through a peer: new paths `/p2p/records/list/<prefix>` and
  `/p2p/records/get/<name>` (`p2p/v3/records.rs`, answered by
  `Responder::handle` from `Snapshot.records`, which the engine fills with
  `StorageRecords`: its hot metadata storages, opened lazily, secrets in
  `Zeroizing`). Asking side `engine/peer_records.rs` (`PeerRecords`, a
  read-only `Storage`). Used only when no storage answered: in
  `pull_folder_records` (map + manifest records) and as `Reach::Peers` for
  the membership (`members_through_peers`, from `pull_ledger3`; offline
  semantics: no write-through, no `resume_pending`, outbox). The mirror is
  always read beside the peer; `members_gap` stays set.
- Health (`engine/health.rs`): `HealthStorage::call` tries once and never
  sleeps (it runs under the engine lock); a resolve error
  (`storage::is_resolve_error`) rests the storage 30 s doubling up to
  240 s (`MAX_RESOLVE_REST_SECS`), other network errors up to 600 s;
  `Conditions::no_network` makes calls fail at once without rest or
  warning; one WARN per storage per outage, recovery line with duration,
  `Health::warn_once` for the membership messages. Fault injection
  `Fault::{Refused, Resolve(n)}` via `set_storage_fault_for_tests`.
- Changes without a storage (owner's requirement: data moves whenever one
  other device is reachable): `put_record_parts3`/`highest_seq3`
  (`records3_io.rs`) keep a record no storage takes in
  `state/pending-records3/` (`may_keep_records_here`: not a member device,
  a configured storage is down). Every successful write notes its seq
  (`Health::note_written_seq`) and every `highest_seq3` that a storage
  answered seeds it, so an offline write is numbered after what the
  storages hold. `heal_kept_records3` (called by `heal_partial_writes`)
  sweeps the pending dir itself, independent of the heal queue (crash
  window, `HEAL_MAX` overflow), and removes a record only when every
  storage meant for it holds the same bytes. If a storage holds other bytes
  under that name, `reseal_kept3` seals the same body at the next free seq
  (access, notes, thumbs, trash settings: kinds no ledger announces whose
  body carries its seq); other kinds stay kept with one warning.
  `trash_settings_fresh` starts from the local copy when no storage
  answers. `publish_manifest` no longer gives up with every storage down.
  `head_list` serves the own newest batch even if unpushed (was
  `min(pushed_max)`). `StorageRecords` answers from the pending dir and the
  membership mirror first, but says 404 only when one of its storages
  answered (503 otherwise), and only to full devices of the vault
  (`RecordSource::may_read`, 403 for others). `PeerRecords` gets from the
  local mirror and pending dir before asking a peer (a quiet round costs
  only the lists), tries the next peer on 404/503, and `Tee` keeps only
  bytes that decode as a record of that name (`record_fits_name`).
  `pull_folder_records` also asks peers when `manifests.wanted` is
  non-empty after the storages.
- Relay: `p2p/candidates.rs` (last good first, demoted after 3 failures,
  retried every 30 min doubling to 6 h) in `quic::Node::register_with`;
  the relay thread resets the demotions (`Node::network_changed`) and its
  waits when the local address changes. The service warns once per relay
  per outage. NAT thread skips the self-probe when
  `p2p::public_addr_is_a_peers` (STUN address, IP and port, equals one a
  peer announces); a certificate refusal in `probe_self` is debug.
- Tests: `tests/offline_sync.rs` (6: both directions with every storage
  away and the catch-up, a quiet offline round asks only lists, a failed
  lookup does not sleep, an offline trash setting incl. a reused seq,
  junk from a peer), `engine::health::tests`, `p2p::candidates::tests`,
  `p2p::v3::records::tests`, `p2p::v3::tests::records_are_refused_to_strangers_removed_and_member_devices`,
  `p2p::tests::a_stun_address_of_a_peer_is_told_apart`.
- Not tried on a real phone. Known limits:
  - The answering side (`StorageRecords`) opens its storages without the
    health wrappers: a peer's request may wait for a storage that is down
    there (its own timeouts apply).
  - `head_list` serves unpushed own batches: if the device then loses its
    state before pushing and writes again, two different batches may carry
    the same seq (a fork the ledger already detects and reports).
  - The membership mirror is written with put-if-absent before the
    readers verify (pre-existing); `record_fits_name` keeps plain junk
    out, but a well-formed record of that name that fails verification
    would still shadow the good one in the mirror.
  - Under `Reach::Peers` the organization (admin list) is not read again;
    revocations are judged against the admins known locally.
  - Records through a peer only when *no* storage answered or announced
    folder records are missing (not per missing membership record); a peer
    must be a full device; other P2P routes do not use `Candidates` yet;
    blocks stay on the writer until a storage answers.
  - Kept manifests and snapshots whose seq a storage already holds with
    other bytes are not re-sealed (their seq is announced): they stay in
    `pending-records3` with a warning.

## Branch `feat/drain-upload-first` (2026-12-03)

`varsto storage drain` minimises downloads (egress). Per pack on the drained
storage (`engine/drain.rs`, spec section 44 "Upload first, download last"):
drop only (copies elsewhere suffice) -> upload first (devices produce the
missing blocks from their own files as ordinary sync uploads; the pack waits,
unread, until the copies appear) -> download (only a pack with a block no
device holds, copied whole from the cheapest holder). In `CHANGELOG.md`
Unreleased.

- Nothing new was needed to make devices upload: `upload_missing` already
  writes every block of a current file that a wanted storage lacks, and a
  drained or draining storage is not wanted (`WriteTargets::closed`), so the
  replacement storage receives replicas of existing blocks. The driver pushes
  its own folders first in a run (`DrainRunLimits::skip_push`; the service
  sets it, it has just synced).
- Who can supply a pack: `DrainItem::objects` (new, `storages3/drain.rs`, only
  when the block map explains the pack) against the manifests' `held` flags
  (`pack_supply`: `Nobody` / `Mine` / `Others`). `UploadMode::{Off, Estimate,
  Run}` in `drain_work`: removal uses `Off` (whole-pack copies as before),
  `--plan` estimates, a run decides. `Others` waits until
  `UPLOAD_GRACE_SECS` (3 days) pass with no pack leaving the storage
  (`DrainState::progress_utc`/`last_left`); `Mine` that the push did not upload
  is downloaded unless the device's conditions held the push (`held_for`).
- Reads from the source are counted in `MoveReport::bytes_read_source`
  (`Runner::source_read`); reads from other storages in `drain_packs`
  (`other_read`). Readers are tried cheapest first by `read_cost(1 GiB)`
  (unknown = free = configured order); the drained storage is read when its
  price is not higher.
- New report/status fields: plan `blocks_upload_first`, `packs_upload_first`,
  `packs_to_download`; run `packs_dropped`, `packs_waiting_upload`,
  `blocks_waiting_upload`, `packs_downloaded`, `bytes_downloaded`; status the
  same totals from the driver's `state/drains.json`. UI: drain dialog facts and
  the storage row (strings in de/es/fi/ru/sv).
- `storages3::drain_plan` `replace` (a drain keeps the number of copies) now
  copies a pack to a target only when some needed block has no live place
  there; blocks that another pack (a device's upload) put there need no copy of
  this pack.
- Limits: a pack is downloaded whole even when only one block cannot be
  supplied; a non-driver device shows zero totals; waiting is by time since
  progress, not by whether a device is online. Tests:
  `tests/drain_upload_first.rs`; `tests/storage_drain.rs` adjusted
  (`skip_push`, upload-first plan counts).

## Branch `fix/gopro-known-files` (2026-12-02)

GoPro files the owner already has, plus fixes from the first real run (HERO7
Black, Android). User guide `docs/gopro.md` ("Files you already have").

- Core (`engine/gopro.rs`): `GoproFile.reuse` (`Reuse`: kind vault | local,
  folder, path, head/tail SHA-256 of the first and last MiB) and
  `reuse_checked`; `GoproJob.already_in`, `reuse_notes`. `gopro_reuse_step`
  runs before a download batch: candidates by name and size
  (`gopro_find_candidates`: destination folder, other folders, the directory),
  their first/last MiB read (`gopro_read_candidate`, vault through
  `view_range`), then a camera task `TaskKind::Match` (`match_task`) compares
  them with ranged reads of the camera. Vault match: the file becomes
  `AlreadyStored` with `reuse` set; local match: stays `Pending`, the
  download task copies it (`copy_local`, re-checks the hashes, falls back to
  the camera when it changed). `gopro_confirm` adds `gopro_vault_problem`
  for every vault-reused file (the file's blocks on a storage, the folder's
  policy met), because `import_verify` only covers files the job imported.
  `FileCounts` has `reused_vault`, `reused_local`, `fetched`;
  `GoproJob::reuse_summary`.
- CLI/API/UI: `--already-in`, `already_in`, `GoproInfo.from_earlier/fetched`,
  Advanced field `already_in`, three count pieces on the row (i18n patterns in
  all five languages).
- Tests: `crates/varsto-core/tests/gopro_jobs.rs` (the camera files there are
  ~2.6 MiB so a ranged check is told from a download by the request log),
  `scripts/test/import-cards.py` (cards at 7 widths, both schemes, Chromium
  without a service).
- Fixes in the same branch: source cards had `height: 44px` from
  `body[data-mobile] form.card button`; runs wait for an unlocked vault
  (`waiting_unlock`) instead of failing; the GoPro settings POST is a hidden
  run (the page posts it every 30 s while the camera is away; a failure used
  to leave a "GoPro settings" row each time); the task bar wraps on phones;
  policy banner joins sentences once; the Camera client does not pool
  connections, falls back past a dropped connection to `/gp/gpMediaList` and
  `/videos/DCIM/`, keeps older cameras awake with `/gp/gpControl/status`, and
  asks a broken window again three times. `GoproLink.kt` joins the camera
  network again by itself after a loss and holds a Wi-Fi lock (not compiled
  here: no Kotlin toolchain on the machine that wrote it; build the APK
  before trusting it). The cause of the HERO7 stall after 94 MiB is not
  proven; phone logs are the next step (`gopro:` lines in the app log).

## Branch `perf/round-records` (2026-12-02)

Each vault record is read once per sync round. Entry in `## Unreleased` (Changed).

- `crates/varsto-core/src/round_records.rs`: `RoundRecords` (shared state, held
  by `Engine::records`) and `CachedRecords`, a `Storage` wrapper placed in
  `open_spec_fresh` OUTSIDE `HealthStorage` (a hit is no request and never
  reports success to the health layer; any error drops everything kept for
  that storage). Not on disk pools. `vault/storage-id*` is never cached.
  Bounded: 2000 entries / 16 MiB, expired entries evicted first. A read that
  began before an own write (generation counter) is not kept. Keeps `get`, `get_bounded`, `list` and `list_after`
  (keyed by prefix and `after`) for `vault/` and `org/` except
  `vault/letters/`, per storage name, only while a round is active. Own
  `put_if_absent`/`delete` drop the key and every listing whose prefix covers
  it (before and after the call). Entries older than `MAX_AGE` (300 s) are
  read again: that is the bound on how stale a revocation or epoch can be in a
  long round (before, every folder's pull re-read them). Errors and values over
  1 MiB are not kept.
- Round scope: `Engine::sync_round` (the outermost one) begins and ends it;
  the service wraps sync plus upkeep (`begin_records_round` /
  `end_records_round` in `service.rs`); the `sync_round` end is a guard (also on
  panic). `desktop::requeue` calls `Engine::suspend_records_round(true)`
  before handing the engine back and `false` after taking it again: whoever
  has the engine in the gap neither sees nor adds kept reads.
  `sync_handing_over` (perf/yield-transfers) hands the engine back through the
  same `requeue`, so it is covered. (`clear_records_round` only forgets what is
  kept; the round goes on.) `forget_storages` (storage list, secret, device
  directory changed by another engine) clears it; `finish_storages` at the
  end of a sync only drops the backends, not the reads.
- Ledger batches opened under an epoch this device has not read yet are stored
  closed and opened at replay with `key_for3` once the epoch is known, so a
  late epoch read delays them, it does not skip them (test
  `a_revocation_and_an_epoch_published_mid_round_are_seen`).
- `replica.rs` opens its own storages (a separate replica device, own
  process), never through an engine's round.
- Not covered: the ledger (it has its own per-round pull reuse), letters, blocks,
  `exists`, and writes made by another engine or process during the round
  (seen next round).
- Tests: `crates/varsto-core/tests/round_records.rs` (counting storage with a
  read log, `StorageCalls::log_reads`; `Engine::set_round_records_for_tests`
  switches the cache off for the "before" figure) and unit tests in the
  module.

## Branch `fix/pair-answer-requires-words` (2026-12-05)

Review finding on the pairing offer: the offerer's confirmation was not enforced. `answer_pair` (desktop.rs) now requires `words` on allow and compares them with `words_match` (pair/v3.rs); `ask` in the status no longer carries the fingerprint (the page keys its dialog on the device name); `pair offer` takes `--words` or reads the typed words from standard input (no `--yes`). Tests: `pair::v3` words_match, desktop `pair_answer` refusals (no words, empty, old `fingerprint` echo, wrong words), `pair_cli` (typed words, wrong `--words`, empty answer). The lab scenarios (`scripts/test/lab/scenarios.py`) use `offer_start` (offer with stdin on a FIFO) and `join_fed` (join in the background, read its words, write them to the FIFO); checked with `py_compile` only, the lab was not run.

## Branch `feat/updater-slh-dsa` (2026-12-03)

Crypto plan WP2 (updater): releases and daily builds carry Ed25519 AND
SLH-DSA-SHAKE-256s (FIPS 205) signatures; the updater needs both. Spec
section 89, RELEASING.md ("Two signatures"), CHANGELOG `## Unreleased`.

- `crates/varsto-slhdsa/src/lib.rs` (format, verify, signing half),
  `update.rs` (`PublicKey` has both keys; `verify_signature` takes both
  signature texts; `.slh` files fetched next to `.sig`/`.minisig`),
  `tools/varsto-slh` (standalone crate, own lock file, includes `slh.rs` by
  path; `keygen|public|sign|verify`), `scripts/sign-release.sh`,
  `scripts/sign-daily.sh`, `daily.yml` and `android-fast.yml` (build the tool
  in its own step, then sign; secret `VARSTO_DAILY_SLH_KEY`),
  `ops/site/daily-sync.py` (mirrors `SHA256SUMS.slh`, shape and key id check
  only), website scripts that copy or delete signature files.
- Dependency: `slh-dsa =0.2.0-rc.5` in `crates/varsto-cli` only (0.1.0 needs
  `signature` 2.3 pre-releases that clash with ed25519-dalek 2). Dev-profile
  optimisation for `slh-dsa`, `sha3`, `keccak`, `digest`, `hybrid-array` was
  added to the root `Cargo.toml`: unoptimised SLH-DSA signing takes minutes
  in the tests. Unaudited; say so publicly.
- `release-key-slh.pub` (key id `89e67bc070620913`) and `daily-key-slh.pub`
  (key id `83b1f2c227b0fe8f`) are the real public keys; the copy in
  `ops/site/daily-sync.py` matches (a test checks it). Before the daily and
  fast publish steps can sign, the CI secret `VARSTO_DAILY_SLH_KEY` must be
  set (RELEASING.md); without it they fail with a clear message. The key files in the tests are TEST keys derived
  from fixed seeds.
- Not verified: a full real release signing with the owner's keys; the daily
  and fast workflows on GitHub (only YAML-linted); builds for Android, iOS and
  Windows (only `cargo check` of the signer for those targets, if listed in
  the PR); interoperability of the signature with another SLH-DSA
  implementation (the crate passes its own ACVP and known-answer tests).

## Branch `feat/p2p-hybrid-transport` (2026-12-03)

Work package 3 of the crypto plan: transport. Spec section 90. Based on `feat/format4-core`; retarget the pull request to `main` after the format 4 core merges. `Cargo.lock` and every `Cargo.toml` are unchanged.

- `pqkx.rs`: `Hybrid<P>` is a rustls `SupportedKxGroup` over the ring X25519 group and `ml-kem` (generic over `Mlkem768`/`Mlkem1024`). `X25519MLKEM768` (`0x11EC`) is in `https_provider()` (first, then ring's classical groups, with the X25519 share sent beside it); `X25519MLKEM1024` (private code point `P2P_GROUP_CODEPOINT` `0xFE4B`) is the only group of `p2p_provider()`, which `p2p::quic::provider()` returns for QUIC, TCP and relayed TLS. `ureq_tls()` plugs the HTTPS provider into a `ureq` agent (S3, rendezvous client, notifications); the rendezvous WebSocket's `tls_config()` uses it too. Not converted: GoPro and Transmission clients (LAN devices), the updater (`curl`).
- `p2p/v3/bind.rs`: session binding. `Binder` (device id, hybrid K6, K6 public keys of trusted devices) is made by `Engine::p2p_binder()` and shared by `Responder::new(.., binder)` and `Client::new(.., binder)`; the service refreshes its keys with `responder.binder().set_keys(e.full_device_keys())` in `install_directory`, beside `set_directory` (tests: `common::p2p::quic_table`). `GET /p2p/bind` with `X-Varsto-Bind` is the first request of a connection; `ConnInfo::bound` holds the device a connection proved, `Responder::authorize` refuses unless it equals the device of the certificate. TCP/relay bind in `tls::connect`/`connect_stream`, QUIC in `Node::connect` (before caching). A registration connection is bound by `Node::connect` and served as bound to the relay.
- `p2p/v3/beacon.rs`: `VARSTO4 tag device port seq epoch mac`, MAC under `derive(K3, "beacon")` of the newest epoch (`SharedKey`, set by the service from `Engine::p2p_beacon_key()` at every refresh); only the newest epoch is accepted, the device must still be a trusted full device.
- Tests that need real handshakes use fixed per-number K6 keys (`test_sk` in `p2p/v3/tests.rs`) so every test device's binder knows the others. The OpenSSL interop test in `pqkx.rs` skips visibly without OpenSSL 4 (or any with `X25519MLKEM768`).
- Open: the ML-KEM-1024 private group has no independent implementation to test against (the 768 group does, with OpenSSL); the keys behind a binding are only as fresh as the last directory read.

## Branch `feat/pairing-rendezvous-hybrid` (2026-12-03)

Work package 4 of the crypto plan (spec section 91), stacked on `feat/format4-core`: retarget the PR to `main` once that merges.

- Pairing (`pair/v3.rs`): hello `v` 4 with an ephemeral hybrid KEM key `eph` (held by `PairingKeys`, passed to `JoinKeys.eph`); the offerer answers `kem_ct`; `mixed_key` derives the session key from the SPAKE2 key, KEM secret, ciphertext and transcript. `words_of_hello` gives the six words; `PairingKeys::fingerprint(name)` now takes the device name. Callers of `JoinKeys` literals must add `eph`.
- Rendezvous (`rendezvous/proto.rs`): `VERSION` 2, owner = hybrid. The owner key stays one `ed25519_dalek::SigningKey` (the ML-DSA half is derived from its seed), so `client.rs` and `keys.rs` signatures did not change; the wire carries `owner` (id), `owner_key` and `sig` as base64 blobs. `MAX_CONTROL_MSG` is 128 KiB. The server crate now depends on `ml-dsa` directly.
- Not done: nothing in `client.rs` (the work package 3 branch owns it); the self-hosted server and clients must be updated together because the protocol version changed.


## Branch `feat/device-key-rotation` (2026-12-03)

Work package 5 of the crypto plan: device key rotation, on top of `feat/format4-core` (retarget the PR to `main` once that merges). Spec section 92.

- A device id is `BLAKE3(enrolment K6)[..16]` (the K8 is not hashed in on purpose, see the spec). `DeviceRecord` carries `enrol_sign_pub`; `record::accept` no longer ties a `device` record's embedded key to the id (the body's check does), and gained the defaulted `RecordTrust::signer_keys_at` hook, the one edit outside this package's files besides `record/kinds.rs` (new kind `DeviceKey` = 31) and `record/tests.rs`.
- `membership3/rotation.rs` has the body, the two signatures and `all_stream_cuts`; `DeviceRegistry::rebuild` builds the key chain (`eras`, `rotations_of`, `signing_key_at`, `signing_keys`) and is re-run after a read of the revocations (a removed device's rotations count up to its cut-off, which `signed_stream_cuts` now lists for `vault/device-keys/`). `Membership::rotate_keys` writes the rotation, the device record and a self-grant per folder; `Membership::open_as` takes the stable id (the engine passes `me3()`; `open_with_admins` still derives it from the key).
- Engine: `engine/rotation.rs` (`rotate_device_keys`, pending keys in `rotation-pending.enc`, `reanchor_ledger3`, `device_key_state`), ledger code takes the key in force per batch (`batch_signer3`, `own_signing_keys3`). CLI `device rotate-keys`, API `POST /api/device/rotate-keys`.
- Not done: member devices of other people's vaults (their ids come from the request code's keys); `p2p_catch_up` and member views verify peer batches with the key in force only (leave to the transport package: a TODO, `engine/p2p3.rs` and `p2p/**` are untouched); vault grants are not re-sealed (the vault keys are held locally); no UI button yet.
- Review hardening (PR #190): a fork of the chain (two records under one number) freezes the device (no key in force) until another device's `device-key-endorsement` (kind 32, `Membership::endorse_rotation`, CLI `device endorse-rotation`) names one; with other devices in the vault a rotation counts only when endorsed, and an endorsement for a record that is not visible (overwritten) freezes the device. Rotations carry cut-offs for the vault and folder epoch streams (highest epoch the old key signed) and `tips` (body hash of the record that ends each cut, checked on read). The self-grant rule accepts only keys already held (the session keeps what it held as `recovered` across the rotation; the engine feeds the keyring's keys on open). `signed_stream_cuts` counts only the verified chain for `device-key`. Known follow-ups (separate PR): pin the rotation by hash against an overwritten record plus a second endorsement; cache verified tips per rotation hash. Key rotation is NOT recovery from a stolen current key.
- Tests: `membership3::tests` (rotation tests), `crates/varsto-core/tests/rotation.rs` (slow: each engine start unlocks with 256 MiB Argon2id).

## Branch `feat/format4-core` (2026-12-03)

Work package 1 of the crypto plan: storage format 4 core. Spec section 88; sections 11 and 77 point to it.

- `algs.rs` is the registry (ids 0 classical-only, 1 format 3, 2 current; everything else refused). `record::FORMAT` is 4. `sig_alg` is in the signed message, the KEM tag is the first byte of a `kem:` body and the first AAD field (`body_aad(..., kem_alg)`), `Junk::BadAlgorithm` is the refusal.
- ML-DSA-87 and ML-KEM-1024 (`crypto.rs`, `kem.rs`, `record/envelope.rs` constants). Known-answer data in `crates/varsto-core/src/testdata/` was made with OpenSSL 4.1 (`genpkey -pkeyopt hexseed:`, `pkeyutl -sign -pkeyopt deterministic:1`, `-encap`); the seeds are in the tests.
- `PassphraseParams::new()` gives 256 MiB (t=3) on desktop and the 64 MiB floor on Android/iOS and in this crate's own unit tests (so the suite is quick). `desktop()` is the explicit 256 MiB form; the floor check in `passphrase_key` is unchanged, so existing 64 MiB files unlock. Integration tests and the CLI use the 256 MiB default and are slower.
- RUSTSEC-2026-0620 fixed by `ed25519-dalek` 3, `curve25519-dalek` 5.1 and `spake2 =0.5.0-pre.0` (features `getrandom`, `std`); one `curve25519-dalek` is left in the tree. `ed25519-dalek` 3 wants `rand_core` 0.10, so keys are made from `OsRng` seed bytes (`from_bytes`), not `generate`. Watch for a stable `spake2` 0.5 and move to it.
- Not done here (other work packages): hybrid ids on the transport, pairing, rendezvous owner keys, device-key rotation, the updater's SLH-DSA signature. The legacy 32-byte Ed25519-only key type is still in `crypto.rs` for alpha-0 ledger objects; records never accept it.
- The post-quantum crates are unaudited (RustCrypto `ml-kem`, `ml-dsa`).

## Branch `fix/android-keepalive` (2026-12-02)

From real phone logs (Samsung, Android 17, travelling): the app log and the
service log stopped mid-sync four times for 62-78 minutes without a shutdown
line and the service came back only when the app was opened; `conditions: not
posted: timeout` 231 times; "no best-network callback" at every start; the
GoPro camera network took the hotel Wi-Fi away for two minutes and the sync
marked files unavailable; thumbnail posts retried every minute for a day.
In `## Unreleased` of CHANGELOG.md.

- Foreground service type is `specialUse` (manifest property
  `PROPERTY_SPECIAL_USE_FGS_SUBTYPE`, permission
  `FOREGROUND_SERVICE_SPECIAL_USE`; `startForeground` passes the type on
  API 34+). Reason: targetSdk 35 / Android 15 stops a `dataSync` service
  after 6 h in 24 (`Service.onTimeout`) and does not let it start again until
  the user opens the app. `connectedDevice` needs Bluetooth/USB-style
  permissions Varsto does not use. specialUse is sideloaded-only fine (Play
  would review the subtype text).
- `KeepAlive.kt`: polls `GET /api/service/busy` every 15 s; busy -> partial
  wake lock `varsto:sync` for 30 min, renewed at every busy poll, released
  after two quiet polls; a failed poll neither extends nor drops it (the 30
  min timeout bounds a hung service). Every 5 min: `keepalive: alive: ...`
  INFO line and `SharedPreferences keepalive/last_alive_ms`. Service side:
  `alive: job=... tasks=... camera_link=...` INFO line every 5 min
  (`heartbeat_text` in `service.rs`, never waits for the state lock).
- `ServiceWatchdog.kt`: WorkManager `PeriodicWorkRequest` 15 min, unique name
  `varsto-watchdog`, KEEP, scheduled from `MainActivity.onCreate` and the
  service's `onCreate`; `VarstoService.running` false -> logs `watchdog:`
  with minutes since last alive and `startForegroundService`. Android 12+
  refuses a foreground-service start from the background unless the app is
  exempt from battery optimisation; the refusal posts a "tap to start"
  notification (id 2, cleared when the app or service starts). Hence the
  exemption request: `VarstoAndroid.hasBatteryExemption()` /
  `requestBatteryExemption()` (system dialog
  `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`, or the exempt list when
  already given), a one-time Overview banner (`batterybanner`, localStorage
  `varsto-battery-asked`, hidden by either button) and a Settings card
  (`batterycard`). Needs `androidx.work:work-runtime:2.9.1`.
- `POST`/`GET /api/device/conditions` are in `engine_free()` (own thread; the
  handler already used the shared `Conditions`). Test
  `desktop::tests::device_conditions_are_posted_while_the_engine_and_the_state_are_held`.
  `GET /api/service/busy` too (test `the_busy_route_follows_the_job_that_has_the_engine`;
  uploads are counted by `UploadRunning`, tasks by `activity::running_count`).
- `Conditions.kt`: best-network request is INTERNET + NOT_VPN, VALIDATED is
  checked in the callback (`bestCaps` only when validated).
- Camera link: `DeviceConditions.camera_link` (posted by `Conditions.read` from
  `GoproLink.joined()`, state connecting|connected; `GoproLink.listener` makes
  the service post at once on every change), `Reason::Camera`
  ("paused while connected to the camera"). `decide()` returns it for every
  class but `Interactive` (the "gopro" upkeep step), before the battery and
  network rules and also against "Do it now" (`decide_in`). Service loop: a
  round, even a requested one, waits (`sync_requested` cleared; the post that
  ends the link frees the Metadata probe and `round_due` starts a round);
  `Waiting::json` shows the camera reason with no counts; UI banner
  `CONDITION_WAIT.camera`, no "Do it now" button for it. Engine:
  `Health::failed` with a camera link skips the storage for this run only
  (no failure count, no rest, nothing saved); `pull_inner` turns
  `files_unavailable` into `held_by_conditions` (reason camera) when the link
  was up at the start or end. Test
  `conditions::on_the_camera_link_sync_pauses_without_failing_storages_or_files`
  and the extra assertions in `service::tests::upkeep_steps_have_classes_and_wait_for_the_charger`.
  Limit: a stale post (older than 20 min) drops the camera link; the app posts
  every 5 min and on change.
- `VideoThumbs.kt`: per-file backoff 1 min doubling to 1 h, round delay the
  same after a failed round (a failed post ends the round), reset after a good
  one; the HTTP error body (first 200 chars) is in the log line.
- Strings: values-*/strings.xml (`service_stopped`, `camera_link_paused`) and
  nine UI strings in the five `ui/i18n/*.json` (text insertion, not re-serialised).
- Not built or run on a device (no SDK here; CI builds the APK). Needs a
  device: the exemption dialog and both cards, the wake lock (`adb shell dumpsys
  power | grep varsto:sync` busy vs idle), the watchdog after `adb shell am
  force-stop` is NOT a test (force-stop cancels WorkManager); use a swipe-away
  plus a vendor kill or `adb shell am kill net.varsto.app`, then wait up to 15
  min, with and without the exemption (the notification appears without it),
  the camera join (notification text, sync pause and resume, no "unavailable"),
  specialUse start on Android 14/15/17, and that no foreground-service timeout
  shows up after 6 h.

## Branch `fix/logs-always-export` (2026-12-02)

Urgent: the owner's Android phone had Varsto "totally stuck" and the logs
could not be got out. Now they can, without the service, HTTP or the page.
In `## Unreleased` of CHANGELOG.md; how-to in `docs/troubleshooting.md`.

- Android: `LogExport.kt` zips `vault/logs/*` (rotated `.zst` as is, others
  tail-capped at 4 MiB and masked for token-like text), the end of
  `service.log` / `restic-run.log` and `about.json` into
  `cacheDir/varsto-logs-<UTC>.zip` and shares it through the existing
  FileProvider (`cache-path`). `ShareLogsActivity` (no UI, own process
  `:logs`, so a hung WebView/main thread of the app does not block it) is
  started by the notification action (VarstoService.notification), the
  static shortcut `res/xml/shortcuts.xml` (long-press icon) and the JS
  bridge `VarstoAndroid.shareLogs()` that the "Save log bundle" button
  calls first. Strings `share_logs_action`, `shortcut_share_logs_*`,
  `log_export_failed` in all six values dirs; UI key "Share the logs" in
  `ui/i18n/*.json`. Not built or run on a device here (CI builds the APK):
  check on a phone that the shortcut and notification action work with the
  service killed (`adb shell kill` the libvarsto process) and with the
  activity frozen.
- Service: `POST /api/logs/bundle` is in `engine_free()` (own thread, not
  the single API worker queue); the handler only try-locks the state for
  `status.json`. Test
  `desktop::tests::the_log_bundle_is_answered_while_the_engine_and_the_state_are_held`.
  Accept loop: it only queues to 8 `http-io` threads, bodies are read there
  (sockets time out), so one blocked request cannot stop accepts; if all 8
  IO threads are stuck the bundle cannot be reached either, which is why
  the native Android path and `varsto log bundle` (reads files, state
  fetch capped at 2 s) exist.
- Desktop: `varsto log bundle` already existed; its state fetch used a
  600 s timeout, now 2 s.

## Branch `ci/android-fast` (2026-12-02)

- New workflow `.github/workflows/android-fast.yml`: on push to `main` (app paths) and manually, builds a signed arm64 APK only (`VARSTO_ANDROID_ARM64_ONLY=1` in `apps/android/build.sh`), Gradle and cargo caches, three attempts against network errors, then the `publish` job (environment `daily`, main only, skipped when `main` has moved on) signs `SHA256SUMS` with the daily key (`scripts/sign-daily.sh --channel fast`, trusted comment `channel:fast`) and recreates the pre-release `fast`. Asset: <https://github.com/janttsu/varsto/releases/download/fast/varsto-fast-android-arm64.apk>. Docs: RELEASING.md, Fast Android channel.
- `ci.yml` cancels in-progress runs for pull requests only.
- Not run yet: the workflow is only linted (actionlint, YAML); the first run on `main` is the test. Needs the Android signing secrets and the `daily` environment (`VARSTO_DAILY_KEY`), as for the daily.

## Branch `feat/conditions` (2026-12-01)

Section C of the GoPro/YouTube/power plan: device conditions. User guide
`docs/battery-and-mobile-data.md`, spec section 87.

- Core: `crates/varsto-core/src/conditions.rs` (`DeviceConditions`,
  `WorkClass`, `FolderNetwork`, `decide`, the shared `Conditions` with
  `process()` for every engine of a process, `Held` error, `probe_linux`).
  `FolderMount.network` (serde default, skipped when absent: every struct
  literal of `FolderMount` needs `network: None`; branches made before this
  one will need that line in their new literals).
- Push (`push_inner`/`upload_missing`): with uploads held, records go and no
  pack, map record or thumbnail is written; a flip mid-upload breaks out of
  the files loop through the normal tail. Pull: `pull_gate` marks the folder
  being pulled; `download_with` (before the temporary file), `cache_file` and
  `prefetch_small` refuse network fetches with `conditions::Held`, and every
  existing "file out of reach" path keeps the file in `pending_remote`
  (`PullReport::not_fetched` counts it as held). `fetch_file` is never held.
  The pull now reads map and manifest records before retrying pending files
  (was after): otherwise a file held on the uploader took two pulls.
- Service: `upkeep_class` by step name (no change to `UPKEEP_STEPS` or its
  constructors; an unknown step is upkeep, verify/scrub/repair are checks
  (the at-risk escape on a phone, the only steps a laptop on battery
  defers), "gopro" is interactive, "import requests" metadata). Metadata
  goes under the battery floor, so rounds run and a held upload's 24 h
  escape is reached (test with the conditions' test clock,
  `advance_clock_for_tests`), skipped steps recorded in `ServiceState.waiting`;
  timer and change rounds wait while metadata waits on a phone; interval
  stretched on battery; `p2p::set_objects_later` answers 503 "later" to
  object requests; `POST /api/device/conditions` is engine- and lock-free.
- Android: `Conditions.kt` (default network, VPN underlying network, battery,
  power save, thermal, data saver; posts on change, every 5 min, every 15 s
  while the service does not answer). `CameraUpload.kt` lost its Wi-Fi and
  "Only on Wi-Fi" switch (pref removed once, `Settings.migrate`; "Only while
  charging" stays), and remembers
  frees refused while blocks wait (`camera-upload-free.txt`, retried once per
  scan). A "busy" answer (503 or "Varsto is busy ...") is a wait, not an
  error: `whenFree` keeps status "waiting", retries 15 s -> 2 min within the
  scan. Service side `/api/upload` waits `UPLOAD_WAIT` (10 s, before reading
  the body) and `UPLOAD_COMMIT_WAIT` (60 s) for the engine, then 503 +
  `Retry-After: 15` (`UploadBusy`); a sync round still holds the engine for
  its whole length (only upkeep steps `requeue`), so uploads wait for it.
  Behind a VPN the network underneath is the best validated non-VPN
  network (Android 12+: `registerBestMatchingNetworkCallback`). Not built
  locally; CI builds it. Not tried on a real phone.
- GoPro (merged from main): a GoPro job takes its spool into a Wi-Fi-only
  folder only when the conditions allow uploads (`gopro_import_ready`;
  otherwise `waiting_network`, files stay in the spool). The per-job
  "Upload over mobile data for this import" (`mobile_data`, `--mobile-data`,
  the Advanced checkbox) lifts the folder's network rule for that job.
- Open: iOS/macOS/Windows providers; the camera
  upload's old "Only on Wi-Fi" choice is not carried into the folder rule
  (the phone default is Wi-Fi only, which is what it asked for; a user who
  had it off gets Wi-Fi only too, by the owner's decision).

## Branch `feat/gopro-import` (2026-12-01)

GoPro import: a third job type next to torrent and YouTube jobs. User guide
`docs/gopro.md`, spec section 85, entry in `## Unreleased` of CHANGELOG.md.

- Core: `crates/varsto-core/src/gopro.rs` (HTTP client on ureq: Open GoPro
  list, `gpMediaList`, HTML directory index with `HEAD`, 16 MiB `Range`
  windows, keep-alive, delete) with `gopro/fake.rs` (a tiny_http camera: the
  three list modes, ranges, cut windows, refusals, delete, request log);
  `engine/gopro.rs` (`GoproJob`, `gopro_tick`). **No camera I/O happens inside
  a step**: list, download batch, check and delete run on a thread per job
  (`TASKS`, polled like `CHILDREN` in `engine/youtube.rs`; a blocking env joins
  it). The job reads the camera's address at each step from
  `GoproSettings.base_url` (the phone's relay port changes per connect).
  `spool_reserve()` and `youtube_storages()` in `engine/youtube.rs` are now
  shared. `import::is_spool_kind` covers `youtube` and `gopro` in
  `import_run`, `import_cleanup_at` and the book merge; `SpoolSource::open_gopro`
  takes the content id of each path from the job.
- Confirmed (`gopro_confirm`): every file copied whole, one check task after
  the last copy (re-list + first/last MiB compared with hashes taken at the
  copy; done while the phone is still on the camera's network, so confirming
  hours later after an upload does not need the camera), `import_verify`
  complete, spool empty. Delete is a separate request (`gopro_request_delete`,
  or `delete_after`); only files equal to the copy (name, size, mtime) go.
- No storage in reach: `import_run` fails with "no storage took the blocks";
  `gopro_import_ready` treats an error naming storage as `waiting_network` and
  keeps the spool. The match is on the message text (a typed error would be
  cleaner).
- CLI/API: `varsto import gopro` (`crates/varsto-cli/src/gopro.rs`), `import
  jobs ... delete-from-camera`, `JobRef::Gopro`, `gopro_row` (+ `JobRow.gopro`),
  `GET/POST /api/gopro/settings`, `gopro_if_due` in `service.rs` (runs on
  phones too; UPKEEP `always("gopro")`). The Wi-Fi password: desktop in
  `secrets.enc` under `gopro-wifi:<ssid>`, Android only in Kotlin (Keystore).
- UI: Import page card, fields, rows (`ijGoproNotes`), `goproKeep` re-joins the
  camera while a job is `connecting` and lets go while it waits for an upload;
  strings in all five dictionaries (script `add_i18n.py` style text insertion,
  the files were not re-serialised).
- Android limit: the page (`goproKeep`) is what re-joins the camera's network
  and posts the relay's new address, so a copy on a phone needs the Import
  page open; a native re-join from the service would remove that.
- Android: `GoproLink.kt` (WifiNetworkSpecifier, no INTERNET capability, never
  `bindProcessToNetwork`, loopback relay through `network.socketFactory`),
  bridge methods `goproSetPassword/Connect/Disconnect/State`, two permissions.
- Not verified: everything against a real camera (endpoints written from
  documentation and memory); the Kotlin code was not built or run locally (CI
  builds it); lab scenario `gopro-card` was not run. No "upload over mobile
  data for this import" switch: nothing gates uploads by network type yet, that
  belongs to `feat/conditions`. iOS, macOS and Windows UI are out of scope.

## Branch `fix/download-progress` (2026-11-30)

A phone downloading a 6.9 GB folder reported `total` 0, so no bar and no
time left, and looked stuck. Fixed in `crates/varsto-core/src/activity.rs`
and the pull (`Engine::pull` in `engine.rs`, `cache_wanted` in
`engine/block_cache.rs`); spec section 32 describes the fields.

- Plan per batch: `plan_downloads` (via `incoming_size`) counts what a batch
  will download and calls `activity::plan_files`; `settle_download` after each
  file compares the bytes the task really counted (`activity::current_done`)
  with the plan (`activity::file_settled`); `settle_rest` drops what a batch
  skipped. `incoming_size` mirrors `merge_one` and the "restore a missing
  file" case only roughly: a misjudged file costs a moment of a wrong total,
  corrected when it settles.
- `TaskView` gained optional `files_done`, `files_total`, `file_done`,
  `file_total`, `size_unknown`, `stalled_since_utc`, `stall_reason`,
  `stall_on` (all `serde(default)`, left out when unset).
- Stalls: computed when a task is viewed (`STALL_AFTER` 60 s since the last
  counted byte, file start or file end). Reasons come from
  `activity::note_trouble`, called by the storage health layer
  (`engine/health.rs`: a storage marked down, and every call it then
  refuses) and by `fetch.rs` for a pool disk that is away. Noted on the
  calling thread's task, else process-wide (fetch worker threads). No new
  network probing; peer unreachability is not used as a reason (the
  activity poller's own asks would blame the wrong device).
- UI: `actPull`/`actLeft` in `ui/app.js` feed the Now card and the top bar;
  `.stalled` bar style in `app.css`; nine new strings in all five
  dictionaries. The events sampler (`sse.rs`) also publishes on changes of
  the new fields, so a stall reaches an SSE-fed page.
- Not verified on a real phone or a real slow storage; the stall test makes
  a task look idle with a hidden hook (`Guard::idle_for_test`).


## Branch `license/agpl-3.0` (2026-11-30)

Relicensing from PolyForm Shield 1.0.0 to `AGPL-3.0-only` with additional
terms; the owner is the sole copyright holder and approved it. Releases up
to 0.0.1-alpha.17 stay under PolyForm Shield.

- `LICENSE` is the verbatim AGPL-3.0 text from gnu.org. Additional terms
  under section 7 are in `LICENSE-ADDITIONAL-TERMS.md` (App Store
  permission modelled on Signal's 2016 GPLv3 one, 7(b) "Based on Varsto"
  notice, 7(c) marking of modified versions, 7(e) no trademark rights).
  `CLA.md` is the contributor licence grant (not an assignment); a pull
  request says "I agree to CLA.md".
- Every source file carries `SPDX-License-Identifier: AGPL-3.0-only`;
  `license = "AGPL-3.0-only"` in the workspace `Cargo.toml`.
- The notice "Based on Varsto, https://github.com/janttsu/varsto
  (AGPL-3.0-only)" is the second line of `varsto --version`
  (`ORIGIN_NOTICE` in `crates/varsto-cli/src/main.rs`, test
  `version_shows_the_licence_notice` in `tests/cli_smoke.rs`), of
  `varsto-window --version` and `varsto-rendezvous --version`, and the UI's
  Help page has an About card with it. Keep it there in every build.
- Website: footer, licence page, compare tables and contribute pages in all
  languages; two new docs pages (`licence-additional-terms`, `cla`) and the
  blog post `2026-11-30-varsto-is-now-agpl` in all seven languages.
  `website/public` is not regenerated on this branch.
- `deny.toml`: dependencies stay permissive-only (a copyleft dependency
  would limit the other licences the CLA allows); workspace crates are
  skipped (`[licenses.private] ignore = true`).

## Branch `p2p-direct-upgrade` (2026-11-30)

Three changes to the peer transfer engine (`crates/varsto-core/src/p2p.rs`,
`p2p/quic.rs`), for a peer behind a NAT that, once relayed, stayed
"relayed via rendezvous" for good. Each is in `## Unreleased` of CHANGELOG.md.

- Upgrade off the relay: `Peers` keeps an `Upgrade` entry per relayed or
  unreachable device in a map shared with the tables that `inherit` from it
  (a background attempt reaches the table in use). When a relay wins the
  race, the direct routes still running finish on a thread
  (`drain_direct`); after that, a request over the relay starts a
  background race of the direct routes when due (`maybe_upgrade`:
  `UPGRADE_BASE` 60 s doubling to `UPGRADE_MAX` 5 min; `heard_from` and a
  new seq bring it forward, no closer than `UPGRADE_NUDGE_GAP` 20 s to the
  last one). A route that answered 200 is taken by the next request
  (`adopt_upgrade`). Failures never touch the relay route or the peer's
  health. `inherit` drops a relayed route only when the addresses or
  `relay_via` changed, not on a seq change alone: records are republished
  as heads change, and dropping the relay then would race on every sync.
  Network changes on our side are not detected for this. Known limits:
  every newer record resets the backoff, so a peer that republishes often
  is tried directly about every 20 s while relayed; a peer whose addresses
  change on every record loses its relayed route at each rebuild (one more
  staggered race); attempts only start from a request over the relay.
- Self detection: `PinnedServer` carries this device's own hash; our own
  certificate where a peer's is pinned fails with `quic::SelfAddress` (the
  text carries `SelfAddress`). `refused_us` ignores it, the address goes to
  `selfs` (TCP and QUIC routes, in `over` and `race`), and the note is
  "that address is this device itself", which `attempt_not_made` skips.
  The self-probe still pins our own hash and passes. `probe_self` itself is
  unchanged: behind a router that loops the port back it still passes.
- Reasons: `PeerStatus::tried` (JSON `tried`, left out when empty) holds the
  direct routes' reasons while relayed and every route's while unreachable,
  plus the addresses not dialled (off our subnets, our own).
  `p2p::path_text` formats it for `varsto p2p status`; the P2P page shows
  it too.
- Tests: `p2p::v3::tests::a_relayed_peer_goes_direct_once_its_address_answers_without_a_restart`,
  `a_working_direct_route_is_never_raced_again`,
  `an_address_that_leads_back_to_this_device_is_itself_not_a_refusal`,
  `p2p::tests::the_status_text_says_why_a_relayed_peer_is_not_direct` and
  the CLI's `peer_line_tests`. Not tried with a real mobile device, a captive network
  or a router that loops the port back.

## State on 2026-11-08

- `main` is the merge of PR #129. Since the 2026-11-07 state: PR #124
  (the review fixes, now built and tested on every platform), #125/#127
  (website redesign), #126 (the pull reuses local blocks; p2p: a failed
  request rests a peer briefly, a rest ends on a new record, a LAN beacon
  or an explicit sync, readers serve finished files mid-pull and share
  requests by peer speed, dead peers are probed side by side), #128 (the
  Resilio Sync benchmark driver and report) and #129 (its results on the
  website). The published daily is `20261108-c50f260`, signed with the key
  of the `daily` environment, on <https://varsto.net/daily/> with its
  screenshots. Everything in it passed CI on Linux, Windows, macOS,
  Android and iOS, and the whole workspace test suite locally.
- Benchmark against Resilio Sync 2.8.1 (docs/testing/resilio-vs-varsto-2026-11.md,
  rendered at <https://varsto.net/docs/resilio-vs-varsto.html>, summarised
  on /compare/resilio-sync/ and /benchmarks/ in four languages): Varsto is
  faster on initial syncs of large, compressible or duplicated data and on
  a lossy link; after a small change it fetches only the changed blocks but
  still takes 3–5× longer (the writer's all-folders sync and the reader's
  re-hashing); its writer service uses several times the memory; Resilio
  Sync is faster on many small files when it does not stall.
- Open from the benchmark: the time to propagate a change, the writer's
  memory, and that a paused service no longer serves peers (by design since
  #113; the driver pauses nothing).

- The repository is <https://github.com/janttsu/varsto>. The old Bitbucket
  repository holds only a commit that points here; do not push to it.
- `main` is `9be27d6` (PR #120), twelve pull requests on top of `46adda31`
  (PR #108), which sits on tag `v0.0.1-alpha.16` = `64346c5f`. **Nothing
  merged on 2026-11-07 has been compiled or tested**: every CI run of those
  pull requests and of the pushes to `main` was cancelled on request before
  any package was uploaded, and no artifact was kept. The first CI run that
  is allowed to finish (the scheduled daily at 03:00 UTC builds `main` when
  it has moved) is the first test of all of it. Release 0.0.1-alpha.16 is
  published on GitHub and at <https://varsto.net/downloads/> with
  `SHA256SUMS` signed by the release key. The published daily is
  `20261106-46adda3` of `46adda31` for every platform (Linux, Windows
  setup, macOS, Android, iOS `.ipa`, rendezvous binary; Actions run
  42208674730); the site serves it at <https://varsto.net/daily/>, and
  the screenshots of that run are on the website. The Android object is
  still named `varsto-daily-android-debug.apk`; the bytes are the release
  build. `Cargo.toml` is `0.0.1-alpha.16`.
- The website on <https://varsto.net> is the build of PR #114, deployed
  on 2026-11-06; `main` now carries it, so a deploy from `main` is safe.
- What alpha.16 contains: [CHANGELOG.md](CHANGELOG.md) section
  `[0.0.1-alpha.16]` and the blog post under `website/src/posts/`. In short:
  storage format 3 (vaults of alpha.15 and earlier must be recreated), folder
  access by an owner's approval (also from the interface: Request access),
  recovery words, the rendezvous service, offline-first joining and sync, the
  Import page with torrent and YouTube imports, the mailbox for offline disks,
  the fixes of the 2026-10-30 code review, a release-signed Android APK and
  `disk init` without `wipefs`.
- The branches still unmerged on GitHub (`bugfix-ui`, `ci-all-platforms`,
  `deps-rustls`, `format2-records`, `ios-ipa`, `policy-device-copies`,
  `test-latest`, `torrent-spool`, `visualization`, `windows-installer`) date
  from 2026-10-10 to 2026-10-16, before format 3, and look superseded;
  delete them after a look, do not merge them. Older experiments, pushed so
  they are not lost and written before format 3: `dht-discovery`
  (`40a84ae0`, peers through the Mainline DHT) and `ios-camera-viewer`
  (`f6736178`, iOS camera upload and a native viewer); they need rework on
  top of `main` before any merge.
- The code review of 2026-10-30 (15 areas, 19 HIGH findings, none critical)
  is documented outside the repository; its HIGH fixes are the `fix/*`
  branches merged through `integrate/review-20261031` into PR #107.

## Merged on 2026-11-07, unbuilt and untested

In merge order. Each is in `## Unreleased` of [CHANGELOG.md](CHANGELOG.md).
Conflicts were only in CHANGELOG.md, this file, `website/public/sitemap.xml`
(site rebuilt) and one spot of `crates/varsto-cli/src/service.rs` where
two branches added functions at the same place (both kept).

- #109 `docs/build-and-lab`: BUILDING.md, the lab runbook, the benchmarks
  guide and fixes of stale references. Documentation only.
- #114 `website/search-snippets`: search titles and descriptions,
  `data-nosnippet` on the alpha warning, a developer section in four
  languages. The translations still await a native check.
- #110 `fix/default-policy-own-disks`: a folder on the default policy in a
  vault without a disk pool or directory storage shows a warning ("no own
  disk") with the reason under the bar, instead of "violated".
- `fix/reads-while-busy`: pages show their data while a sync holds the
  engine. `Busy.folders` (the folder list when the job took the engine)
  answers `/api/folders`; `readcache` also keeps `DISK_ROUTES` answers in
  `<home>/state/readcache/` (emptied by `invalidate`, so by any change, lock
  or `invalidate_all`; no file names on disk) and `read_while_busy` serves
  them stale (a status whose folder ids differ from the job's list is
  dropped). With such a fallback a read waits `FRESH_WAIT`, not `BUSY_WAIT`.
  The UI shows a placeholder (`body[data-loading]`) and retries on a busy
  answer; `/api/files` is memory-cache only. Test:
  `scripts/test/busy-ui.test.js`.
- #111 `fix/list-thumbnails`: thumbnails in the file list on phones;
  `/api/thumb` answers 503 with `Retry-After` while the engine is busy.
- #113 `fix/pause-stops-p2p`: pausing the service stops peer-to-peer too,
  and the user's pause survives a restart (`<home>/service-paused`). Check
  on a phone that Varsto traffic stops, and whether pairing needs
  peer-to-peer while paused.
- #112 `feat/notify-channels`: push notifications through ntfy (also
  self-hosted), Pushover and a Telegram bot: `varsto_core::notify`, the
  Notifications card in Settings with a guided setup per service, `varsto
  notify …`, [docs/notifications.md](docs/notifications.md). About 4 000
  new lines; the external APIs have not been called for real, and the
  store links in the setup guide are from memory.
- #115 `fix/join-reads-org-admins`: joining reads the organization's
  manifest and adopts vault epochs and revocations only from administrators
  (review membership gap "`Membership::join` without an administrator
  list"); and no panic when an epoch claims the last number.
- #116 `fix/restic-mirror-private`: the restic mirror root and folders are
  created mode 0700 (review imports-1).
- #117 `fix/activity-request-access`: the activity log's "holds no key"
  line has the folder row's access button.
- #118 `fix/recovery-kit-format3`: `varsto recovery kit` prints the format
  3 kit with both word sets, says in capitals when the recovery words are
  missing, and `--shares` splits both sets (review CRYPTO-1). The Help page
  and the kit dialog say the same.
- #119 `ci/daily-environment`: the daily package job names the `daily`
  environment (its secret `VARSTO_DAILY_KEY`; the repository secret is
  deleted, so a daily built from a `main` without this change would fail
  at signing, which can no longer happen).
- #120 `fix/share-request-keys-sealed`: a pending share request's K6/K8
  keys are sealed under the device passphrase (`share-request.enc`;
  review CRYPTO-2). `share request` asks for the passphrase and `share
  accept` needs the same one. The organization request
  (`org.rs`, `org-request.enc`) is sealed the same way on the branch
  `fix/org-request-sealed`.

## Remote-run YouTube and torrent imports (branch `feat/import-remote-run`)

Section B of the GoPro/YouTube power plan: a phone queues, a
computer runs. Spec section 86, [docs/youtube.md](docs/youtube.md) and
[docs/torrents.md](docs/torrents.md) ("Run on another device").

- **Carrier.** The mailbox task board (`mailbox.rs` `Task`/`BoardEntry`) was
  checked and does not fit: its entries are staged pool objects (key, size,
  pool, target disk) that a reader fetches. A request is a few strings, so
  there is a record kind of its own: 30 `import-remote`
  (`vault/import-remote/<device>/`, registry key, newest seq wins, a full
  device writes it). Letters (kind 29) were not used: they would show up in
  the Letters inbox. One body per device holds its requests, its claims, its
  runner capabilities and the rows of the jobs it made (`import_remote.rs`).
- **Exactly once.** The runner's round (`engine/import_remote.rs`, upkeep step
  "import requests", `varsto import jobs pickup`) runs under `exclusive()`
  (the home lock); the claim is saved to `state/import-remote.json` before
  the record is published, and `RemoteRunner::find` answers a request with
  the job that already exists for the same address or info hash, so a crash
  between job and claim, a lost state file or two processes never make a
  second job. Tests: `crates/varsto-core/tests/import_remote.rs`,
  `crates/varsto-cli/tests/import_remote_cli.rs`.
- **What travels.** Only the address or torrent, folder, storage, reserve and
  copies. The computer uses its own download directory, throttling and RPC.
  `varsto import ... --on` refuses options that name those.
- **Engine-free reads.** The page reads the outbox, the tracked rows and the
  runners from `state/import-remote.json` (`import_remote::remote_rows`,
  `runners_json`), as it does for the job files. `JobRow` gained `device` and
  `space`: `gopro_row` (branch `feat/gopro-import`) needs `device: None,
  space: None` in its literal after the merge.
- **Space check** (display only): `import_remote::preflight_torrent` runs the
  batch planner on the whole job; `POST /api/import/preflight`. A phone checks
  against the free space and floor the computer published.
- **Not done or uncertain.** Not tried between two real devices or on an
  Android phone: the Rust and the web page are tested, the WebView is not.
  The torrent `.torrent` file in a request is limited to about 1 MB. A job
  that was removed on the computer shows "Removed on the other device". The
  computer's rows are republished at most every 30 seconds, so progress on a
  phone lags; a phone gets answers only after its own next sync round
  (`import jobs pickup` forces one). The runner's free space is measured on
  `~/Downloads/varsto-youtube`'s disk; a torrent job may download elsewhere
  (transmission's own directory) so the published figure can differ. YouTube
  size is unknown before listing, so there is no whole-job estimate for it.
  Storage names in a request are the asking device's; a computer without
  that name refuses ("unknown storage"). Any permanent error of making the
  job (a folder that exists with `--storage`, an unreadable address) is retried
  every round for an hour before the request is refused, so the asking
  device shows "Waiting for ... to pick it up" until then. An idle device
  costs one listing per other device and storage per round, no reads; each
  record is padded to a 64 KiB class and three are kept per device.

## Open

- **Branch `feat/mailbox`** (pushed, no pull request): letters between
  devices (kind 29, `docs/messages.md`). On 2026-11-30 the limit went from
  16 KiB to 60 KiB (61 440 bytes of UTF-8, counted in bytes at send, at
  accept and in the app's byte counter), and three fixes followed: a
  letter body decodes to at most 64 KiB and a letter object is read up to
  128 KiB (`RecordBody::max_decoded`, `max_part_read`); a letter listed or
  sealed in more than one part is junk, refused before its parts are
  fetched (`RecordBody::max_parts`, `Junk::MorePartsThanKind`); the
  recipient keeps, per storage, the letter objects it has read (`seen` in
  `state/letters.json`, pruned to what the storage lists) and fetches only
  new ones, and the sender keeps the highest seq it wrote per recipient
  (`sent_seq`, `write_record3_after`) so a deleted letter's name is never
  reused. A listed object of a letter this device deleted is deleted again
  by name, unread. Deletion stays immediate (no trash). `varsto message
  send` takes `--from-file <path>` (`-`: standard input). The service's
  JSON answers now always carry a Content-Length: the command line's
  client could not read a chunked answer, which tiny_http sends from
  32 KiB on (a full letter, or a long list). Tested with the core and CLI
  test suites on one machine; no sync between two real devices was run.

- **Branch `integrate/review-20261107`** (pushed, no pull request, not
  compiled or tested; builds are on hold and the `Daily builds` workflow is
  disabled with `gh workflow disable daily.yml`, re-enable it with `gh
  workflow enable daily.yml -R janttsu/varsto`): `main` plus five fix
  branches made on 2026-11-07, merged with only CHANGELOG conflicts.
  `fix/org-request-sealed` (the organization request sealed under the
  passphrase, like CRYPTO-2), `fix/imports2-logging` (imports-2: the
  newest snapshot of a backup is never expired by age while the backup
  runs; logging-1/-4: optional and wrapped secrets are cut, the
  passphrase, device keys, K11 and secret environment variables are
  registered), `fix/engine-review-4-9` (ENGINE-4…9: the conflict winner is
  secured before the local file moves, a file that changes while scanned
  waits for the next scan, `permissions: off` is honoured, pulled files
  keep their mtime, temporary files are removed on error and stale ones
  by the scan, short state writes take the home lock) and
  `fix/membership-gaps` (below). One pull request from this branch is
  enough; its CI is the first test of all of it. Open points the
  sub-branches name: automatic re-keying from every owner's sync can fork
  a folder epoch when two owners sync at the same moment; the 24-hour age
  for stale temporary files is a guess; about 44 other configuration
  writes still skip the home lock; devices on older builds still expire
  the last snapshot by time.
- Build and test everything above: let one CI run finish, run the unit
  tests, and try the notification channels, the thumbnails on a phone and
  the pause on a phone. Until then no daily or release should be trusted.
  What has been done without a build: `cargo fmt --check` (two files fixed
  in PR #122), the Python tests of `ops/site`, the import-UI node test,
  YAML and JSON checks, and a read-through review of the whole merge
  (46adda3..main) whose seven findings PR #122 fixes. A `cargo check`
  (type check only, no tests, no binaries) run by that review passed for
  `varsto-core` and `varsto-cli`; `varsto-ffi` failed because
  `desktop.rs` and `service.rs` referenced `crate::notifications::api`
  and `crate::default_device_name`, which only `main.rs` had. PR #122
  moves them into `notify_api.rs` and `device_name.rs`, which the ffi
  crate includes by path. Not re-checked after the fix by hand, but the
  scheduled daily run 42360310657 (started late, 09:34 UTC on 2026-11-07,
  on `main` = f96a9c9, before PR #122) was the first real compile: Linux
  stopped at `cargo fmt --check` (the two files PR #122 formats), macOS
  and iOS stopped at the two ffi errors PR #122 fixes, Android built its
  APK, and the run was cancelled before packaging; its four artifacts were
  deleted and nothing was published. Clippy and the test suites have not
  run on the merged code yet.
- Membership gaps the review left open are fixed on `fix/membership-gaps`
  (not merged, not compiled or tested): the registry cut-off ends below
  the first sequence number a removed device left empty; a member of
  another vault applies a removal from the folder epoch record (the
  removed owner's grants, directories and later epochs do not count); a
  folder the remover could not re-key is re-keyed at the next sync of an
  owner device holding its key (`rekey_after_removals`). What remains is
  inherent and in spec 77.20: a key already held cannot be recalled, so
  the removed device reads what was written under its keys, including a
  not re-keyed folder until such an owner syncs (never, while all of its
  owners are removed and nobody recovered it); a member cannot learn that
  an owner was removed from the vault before a folder epoch says so; old
  data is not re-encrypted. Medium findings
  of the review still not re-checked: logging-1/-4 (scrubber gaps), CLI-3/-4
  (`current_exe()` after an update), QUALITY-1/-2 (mutex `unwrap()` in
  service.rs, `set_var`), imports-2 (retention can delete the last
  snapshot), ENGINE-4…9 (everyday error paths of the sync engine).
- GitHub settings, made 2026-11-07: the ruleset "protect main" (no deletion,
  no force push, changes only through pull requests, no bypass: the
  maintainer merges pull requests too) and the `daily` environment
  (deployment branch policy: `main` only) that holds the secret
  `VARSTO_DAILY_KEY`; the repository secret of the same name is deleted.
- A full lab run (`scripts/test/lab`, every scenario) with the alpha.16
  binary has not been done since the review fixes.
- Android: the APK is signed with a new release key. An installation of an
  earlier debug APK (alpha.15 or an older daily) does not update over it: it
  must be uninstalled first, which removes that device's copy of the vault.
  The daily file name stays `varsto-daily-android-debug.apk` (the signed list
  keeps the name); the bytes are the release build.
- Interface: after an owner approves a request, the asking phone shows the new
  state at its next status poll, not at once. Four Help texts still call
  the vault key "the 24 recovery words" (join and forgot-passphrase hints).
- The Finnish, Swedish and French texts of the interface and the website are
  machine translations awaiting a native check.
- CI: on the v0.0.1-alpha.16 tag the two publishing jobs (draft release,
  screenshots-latest) failed because `gh` ran without a checkout and without
  `GH_REPO`; the release assets and screenshots were uploaded by hand from the
  run's artifacts, and PR #108 adds `GH_REPO` so the next tag works unattended.

## How things are done

- Building every platform, the CI workflows, the Scaleway fallback, screenshots, the daily channel and the website: [BUILDING.md](BUILDING.md). Releases and signing: [RELEASING.md](RELEASING.md). CI builds
  every platform on GitHub-hosted runners (Linux about 1 h 45 min, macOS about
  1 h 10 min); the maintainer signs with the release key on the build machine (not offline until the beta). The daily workflow signs in CI
  with the secret `VARSTO_DAILY_KEY` of the `daily` environment (runs from
  `main` only); the Android release signing
  uses the `VARSTO_ANDROID_*` secrets. The private keys live only on the
  maintainer's machine (`~/.config/varsto-release/`, mode 600) and are never
  printed or committed.
- Local builds go to `<big-disk>/varsto-lab/cargo-target-<branch>` with
  `-j 2`; the root disk is nearly full. Prefer CI for anything heavier than a
  unit test. The packaging scripts read `<repo>/target`, so for them link
  `target` to that directory instead of setting `CARGO_TARGET_DIR`
  (BUILDING.md, "A layout for build outputs").
- Commits: the maintainer's noreply identity, `TZ=UTC`, no attribution
  trailers of any kind. Pull requests against `main`; never a direct push,
  never a force push. Everything in the repository is in English and holds no
  personal data (the demo vault is invented).
- Tests: [TESTING.md](TESTING.md). The lab (`scripts/test/lab`) must cover
  every scenario before a release, not only the changed areas; the
  step-by-step runbook is [docs/testing/lab.md](docs/testing/lab.md).
  Benchmarks and real-NAT tests: [docs/testing/benchmarks.md](docs/testing/benchmarks.md).
