# Logging

Status: implemented; section 45 of [the specification](../spec/alpha-0-format.md) records what is built.

Every Varsto program (background service, CLI, tray, desktop app, mobile library, app shells) keeps a **local debug log, on by default at level `debug`**, so that a problem can be investigated after the fact on the device where it happened. The log is for the owner of the device: it stays on that device and is never uploaded. Logging must never weaken the security model: the things that protect the data never appear in it.

## Where

- `<home>/logs/varsto-<component>.log`. Homes: Linux `~/.local/share/varsto`, macOS `~/Library/Application Support/Varsto`, Windows `%APPDATA%\Varsto`, Android `<app files>/vault`, iOS the app's vault directory, or `--home`/`VARSTO_HOME`.
- Components: `service` (`varsto service run`), `desktop-app` (`varsto desktop`, which runs the service in-process), `cli` (every other command), `tray`, `ffi-ios` / `ffi-android` (the mobile library, with the iOS app's own lines under module `app`), `app` (the macOS menu bar app and the Android shell, written by small native loggers in the same format).
- The directory is mode 0700 and the files 0600. `varsto log path` prints the directory.
- The service still writes its notable events (info and above) to stderr, which the launch agent, systemd unit, tray or Android shell keep in `<home>/service.log` as before.

## Format

One record per line (continuation lines of a multi-line message are indented by four spaces):

```text
2026-10-13T13:30:38.123Z DEBUG service[4242/sync] varsto_core::engine: push done subject=Photos ms=812 result={"files_changed":3}
```

RFC 3339 UTC time with milliseconds, level, component, `[pid/thread]`, module, message, then `key=value` fields (values with spaces or quotes are quoted and escaped).

## Levels and configuration

- Levels: `error`, `warn`, `info`, `debug`, `trace`. Default `debug` (a user decision: everything that happens is logged). `trace` adds the per-block events: every block read or written on a storage, every block asked of or served to a peer, write-target decisions per file.
- The level is taken from, in order: the command-line flag `--log-level`, the environment variable `VARSTO_LOG`, `log_level` in `config.json` (set from the interface), the default. A bad value in `VARSTO_LOG` or the configuration falls back to the default; a bad `--log-level` is a usage error (exit 2).
- A level can be a filter: `debug,varsto_core::p2p=trace` (longest module prefix wins). The plain level applies to Varsto's own modules; other crates log at `warn` (or less when a lower level is asked) unless named, e.g. `rustls=debug`.
- The interface can change the level while running (Settings → Logs); `VARSTO_LOG` and `--log-level` still win for that process.
- Levels are checked before a message is formatted, so disabled levels cost one comparison.

## What is logged

At `debug`: each command with its arguments (values of secret options replaced) and its outcome and duration; each local API request (method, path and query without the session token, status, duration); the start, end, duration and a compact summary of every engine operation (push, pull, sync, fetch, fsck, policy checks, verification, bit-rot checks, repair, backups and their expiry, restic mirror setup and checks, data moves, placement changes, disk insert, check, eject and retire, fetch plans, strongrooms, sharing, organizations, membership changes, configuration reloads); ledger batches sealed and pushed (sequence numbers, event counts), ledger objects found per device, manifests published (sequence, file counts); every storage request other than block objects (backend, operation, object name, bytes, result, duration), failed storage requests of any kind and S3 clock-skew retries; peer-to-peer requests other than blocks (peer device name, path, status, bytes, route, duration), connections and route decisions; restic invocations (arguments, exit code, duration, the end of stderr); MCP tool calls (tool, folder and path, outcome); the service loop (each sync round with counts and duration, upkeep duration, reloads). At `info` and above: the service's notable events (disks, policy alerts, backups, p2p state). Errors are logged with their full context chain.

## What never appears

- **Keys and secrets:** vault, device, folder, share, replica and peer keys; signing keys; passphrases; recovery words and recovery shares; the service token; MCP keys; share, replica and organisation tokens; S3 secret access keys; rclone tokens; restic passwords; security-key PINs and secrets.
- **Contents:** plaintext file contents, decrypted manifests, thumbnails and other decrypted metadata blobs. Reports logged in summaries are the operation's counts and names, never data.

What **may** appear, because this log is the owner's own record on the owner's own device: file names and paths, folder, device and storage names, storage endpoints and bucket names, access key ids, object names (chunk ids are keyed hashes), sizes, timings, peer addresses.

## Enforcement

1. **Types.** Secret types print `[redacted]` in `Debug` (`SecretKey`, `SigningKey`, `DecapsKey`, `Keys`, `FolderKeys`, peer snapshots and tables, `S3Config`'s secret, `SecretStore`'s values, share, replica and sealed tokens, folder records' keys, recovery shares, organisation results with words or tokens, restic holds, the service file, transmission's RPC settings); see `varsto_core::redacted_debug!` and `redacted_opaque!`.
2. **Field names.** A field whose name says secret (`passphrase`, `password`, `secret`, `token`, `mnemonic`, `words`, `pin`, `*key_hex`, `vault_key`, …) is written as `[redacted]` whatever it holds; operation summaries drop such keys too.
3. **Scrubber.** Every finished line (and every file of a diagnostics bundle) passes `varsto_core::logging::scrub`: values the process registered (the service token; storage secret keys when opened or unlocked; every passphrase the device keys are unlocked or saved with, from the environment, the prompt, the system keyring or the interface; recovery words, MCP keys and the transmission password given in the environment; a vault key being joined with), keys registered by keyed hash only (a 64- or 128-digit hex rendering of a registered key: the master key, the device signing key whole and as its Ed25519 and ML-DSA seeds, folder keys including K11), token shapes (`vmk_…`, `vst1.`/`vst2.`, `vot1.`, `<hex id>.<64 hex>` share and replica tokens), assignments whose name says secret (`token=…`, `X-Varsto-Token: …`, `"password":"…"`, `Bearer …`, and the way `Debug` prints an optional or wrapped value, `password: Some("…")` or `password: Command("…")`, cut through the closing parenthesis) and runs of 12 or more BIP-39 words.
4. **Code.** Code never passes a secret to a log macro in the first place; the layers above are defence in depth.
5. **Tests.** `crates/varsto-core/tests/log_secrets.rs` logs every kind of secret through every macro form (Debug, Display, message text, fields with secret and neutral names, typed fields) at every level and asserts that none appears in the log files or the bundle, that file names do, and that the files are 0600 in a 0700 directory. `varsto_core::logging` unit tests cover the scrubber, filters, format and rotation.

## Where the time goes

Logs are also for finding slowness. Three things serve that, all independent of the level except where said.

**Round summary.** When a service round ends (the sync of every folder and the upkeep steps after it, or a command-line `varsto sync`), one INFO line says where its time went. The message is a short sentence for people (`round summary: sync (requested) 1313.0 s, down 6.9 GB (best p2p-direct 5.5 MB/s), ...`); the fields are stable:

| Field | Meaning |
| --- | --- |
| `kind`, `why`, `ok` | `sync`; `requested`, `interval`, `files changed` or `command`; whether the sync succeeded |
| `total_ms`, `sync_ms`, `upkeep_ms` | the whole round, the engine's sync, the upkeep steps |
| `phases` | `name:ms,…`: `records` (every read of membership, device, folder and grant records, summed), `sync.all`, `pull.<folder id prefix>`, `push.<…>`, the engine's own upkeep (`ledger_upkeep`, `manifest_upkeep`, `forward`, `mailbox`, …) and `upkeep.<step>` for each service step that ran. A step inside another is counted in both |
| `routes` | `route/dir:objects:bytes:ms:mbps,…`. Routes are `p2p-direct`, `p2p-lan`, `p2p-relay` and `storage-<name>`; `dir` is `down` or `up`. `ms` is the wall-clock time the route was busy (overlapping transfers merged), so `mbps` is what the link did, not a per-request speed. A served answer has no duration: its `ms` runs from the first to the last answer |
| `storages` | `name:requests:ms:retries:errors:sent:got:slowop@prefix:slowms,…`. `ms` is summed over requests (they may overlap); `prefix` is the slowest request's key with ids and file names replaced by `*` |
| `reads`, `dup_reads`, `dup_keys`, `dup_ms`, `dup_top` | record reads (`get`, `list`, `list_after`, `exists` outside blocks), how many were of a key already read in the round (a page of a paged list counts by its start key), how many keys, the time the repeats took (each key's average read time times its repeats), and the three most repeated key prefixes |
| `busy_waits`, `busy_wait_ms` | requests to the local API that waited 50 ms or more for the engine, and for how long in all |

Counting is process-wide while the round runs: a request made by an API thread or a fetch worker counts for the round. Phases come only from the thread that runs the round. Nothing is counted between rounds.

**Per-transfer lines (debug).** `p2p request peer=… path=/p2p/object/… status=200 bytes=… route=… ms=…` for each object fetched from a peer (the transport's own `quic …`/`tcp … -> 200, N bytes` line for an object is trace now); `p2p object served (read) bytes=… ms=…` for each object served (the time is the read, not the send); `storage request … op=get|get_range|put_pack|put_built_pack key=…packs/… result|sent=… ms=…` for each pack read or written. Chunk objects stay at trace (thousands per sync). A paged list says where it started (`after=`).

**Waits for the engine.** A request or job that had to wait 50 ms or more for the engine logs `waited for the engine waiter=<what asked> holder=<what had it> ms=… got=<true|false>` at debug, at INFO above 5 s. `holder` is the job's name (`sync`, `trash`, `scrub`, `upload`, a request's path).

**`varsto log perf [FILE|DIR] [--min-secs N] [--limit N] [--at UTC-TIME] [--json]`** reads a log file or a directory of `varsto-*.log[.zst]` files (this device's logs when none is given) and prints the rounds (start, why, total, sync, upkeep, bytes down and up, requests, repeated reads, API wait), then one round in detail (the slowest, or the one running at `--at 2026-11-30T20:10`): phases, throughput per route, storages with retries and errors, repeated reads. After that the slowest storage requests, fetch speed samples and the longest waits for the engine. Logs written before the round summary existed are rebuilt from their `sync start`, `pull done … ms= result=`, `storage request … ms=`, `service sync round` and `service upkeep after sync` lines; the output says so, and for those the routes are the pull's own totals (`peers`, `storages`), repeats count only `get` and `list`, and `records.before_pull` is the time from `sync start` to the first `pull start`. A directory is read file by file, oldest first; `all.log` of a log bundle is read only when no `varsto-*` file is there.

## Size

- Rotation by size: the active file is rotated when it passes **10 MiB** into `varsto-<component>.1.log.zst` (zstd level 3), older ones shift up; **5 files per component** (the active one and 4 rotated). The whole directory is capped at **64 MiB**: the oldest rotated files of any component go first; active files are never removed. Phones (the mobile library and the Android service): 6 MiB per file, up to 30 rotated files per component, 48 MiB in all; rotated files are compressed, so the cap bounds the history (about a week at debug), not the file count. A log bundle holds them decompressed.
- Writes are buffered and written as whole lines with one `write` on a file opened for appending (several processes may write the same component's file); the buffer is written every second, at once for warnings and errors, at exit and on a panic. A process notices when another one rotated the file and reopens it.
- A panic is logged with its location and a full backtrace before the default handler runs.

## Diagnostics bundle

`varsto log bundle [--output FILE]` or Settings → Logs → "Save log bundle" writes a `.tar.zst` with the log files (decompressed and scrubbed again), the end of `service.log` and `restic-run.log`, `about.json` (version, platform, log level), the service's state (`/api/state`) when it runs and `config.json` (no secrets in it). Nothing is sent anywhere: the owner looks through it and decides whether to share it. The command prints a reminder that it contains file, folder, device and storage names.

## User control

- `varsto log path`, `varsto log tail [--component X] [-n N] [-f]`, `varsto log bundle`, `varsto log perf` (see above).
- Settings → Logs: level, space used, "Open log folder" (computers), "Save log bundle".
- No telemetry, no automatic upload, no crash reporting service. Logs are never synced, never stored on a storage, never included in backups made by Varsto, and never collected by CI as artifacts; the VM lab collects them from its test VMs on purpose (`TESTING.md`).

## Later

Encryption of the log at rest (a separate log key so that logging works while the vault is locked; row- or block-level encryption so the last line survives a crash) may come before a non-alpha release, on top of the rules above, never instead of them: a bundle must contain no secrets even if a log key leaks.

## Platform notes

Linux, Windows, macOS: files in the home as above. iOS: the library writes `varsto-ffi-ios.log`; the app logs through `varsto_log(level, msg)`. Android: the service binary writes `varsto-service.log`, the Kotlin shell `varsto-app.log`; nothing goes to logcat. The macOS menu bar app writes `varsto-app.log` itself.
