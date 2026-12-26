# Changelog

All notable changes to Varsto. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are the
git tags `v<version>`. Each released version also has a blog post under
`website/src/posts/`, and the storage format is described section by section
in [docs/spec/alpha-0-format.md](docs/spec/alpha-0-format.md) (referred to
below as "spec").

Every version so far is an alpha: not for production data, formats may still
change, and there is no compatibility between alphas unless a section says so.

Tags `v0.0.1-alpha.3` and `v0.0.1-alpha.9` do not exist: those versions were
folded into the next tag (alpha.3 into alpha.4, alpha.9 into alpha.10). The
spec still names them because sections were written as the work was done.

## Unreleased

### Added

- The tray's status line says when the service holds the device directory but has not answered for two minutes ("Not responding", with its process number), how long a long job has been running, and when no round has finished for three intervals (at least 30 minutes).
- Danish (dansk): the web interface, the tray and macOS menu bar, the Android and iOS texts, and the website (pages and blog) can now be read in Danish. The command line stays English. The Danish screenshots appear on the website after the next CI run.

- Files tab: folders open one level at a time (subfolders first, a path line with Up, Backspace and the Android Back button go up; the filter still searches every level), sorting by name, size, modified date, state or last use (column headers on wide screens, a sort menu on narrow ones, remembered in this browser), compact rows that mark only files that are not on this device, a thumbnail that falls back to a type icon, and one sticky toolbar with the rarely used actions in a menu. The Folder access card is collapsed with a count unless something needs a decision, and the banners above the list take one line. Arrow keys, Enter, Backspace and `/` work on a desktop; `scripts/test/files-browser-ui.test.js` tests the tree and the order.
- Counters of what keeps a phone busy, per cause: UDP datagrams and TCP requests sent, timer wakeups and the Android app's wake-lock time. `varsto service counters` and `GET /api/service/counters`; in memory only, nothing about devices or files ([docs/architecture/battery.md](docs/architecture/battery.md)). No behaviour changes.
- A server you do not trust can hold one folder in plaintext and the others only as ciphertext: `varsto server invite <folder> --storage <a directory on that server you reach> [--replica]` prints one token, `varsto server join --token-file <file> --store <dir> --folder-dir <dir> [--replica-target <dir>]` on the server makes it a member of that folder and, optionally, a keyless replica, in one device directory. The server never gets the vault key or another folder's key ([spec F-045](docs/spec/alpha-0-format.md)). Lab scenario `untrusted-server`.
- `varsto replica list|approve|remove`, and the same on the Sharing page: a replica waits for the owner's approval; the page also shows a replica this device keeps ("encrypted only, no key here"). The service runs the replica of its device directory after each sync, also while the vault is locked.
- Lab scenario `phone-idle-chatter`, which captures what an idle phone on battery sends and holds it against the counters, and `scripts/bench/phone-battery.sh` for measuring battery use on a real phone.

### Fixed

- **Data loss: a device of another vault could delete a vault's packs.** When a bucket or directory was emptied and set up again for a new vault while a device of the previous vault still had it configured, that device's garbage collection deleted the new vault's packs as "unknown" after 48 hours, without a line in any log, and status went on saying that every block had a storage copy. Now: (1) nothing is written to or deleted from a storage whose vault marker names another vault; the storage is left out with the reason ("storage ... belongs to another vault"), and `status` says so; (2) garbage collection never deletes a pack that no claim and no block map of the vault names, however old; `varsto gc orphans` only removes packs the ledger shows dropped and counts the unknown ones; (3) every delete on a storage is logged at INFO with its key, garbage collection with the reason; (4) every bit-rot check (daily) lists each storage once, cold ones too, and compares the listing with the ledger: missing packs go to the repair queue at once, `status` and `varsto scrub status` say "N of M packs recorded there are MISSING", and "without storage copy" no longer counts copies that wait for repair; (5) when more than 8 copies wait, the service's repair run takes up to 8 GiB instead of 256 MiB. Not covered: a program older than this version that belongs to another vault and still has working credentials deletes as before; give every vault its own credentials, and replace them when a bucket is reused (spec section 95).
- Windows: the programs are built with Rust 1.100.1 again. Programs built with Rust 1.101.0 and the mingw-w64 linker crashed when they started (a page fault in the first read of a thread-local), which failed both Windows jobs of CI.

- `varsto sync` while the background service runs asks the service to sync instead of opening the vault itself. Before, it locked the service out for the whole round: no peers were served, and a device that joined during a long upload saw no file list until the upload ended. The command waits for the round and exits non-zero when it, or a reported folder, fails, or when the service is paused (`--no-wait` only asks). With a folder named the service still syncs every folder and the command reports that one.
- A published version now always has its data. A file changed between the scan and its upload could leave the file list naming content that neither the author nor a storage had, and another device waited for it for ever. With peers, the new versions of files up to 16 MiB (512 MiB together) are now sealed into `publish-staging` in the device directory before the list goes out; the upload and the peers read those copies, also after the file has been edited again, and they are removed once a storage holds them. A new version that is neither sealed nor stored is listed only while the file is still as scanned (larger files still reach peers before their upload); one that changes during the upload is scanned and listed again at once.
- `varsto fsck` now exits non-zero for everything it reports as wrong, a pack copy missing on one storage included. Exit codes: 0 clean; 1 data at risk or wrong (also when fsck itself fails); 2 clean as far as checked, but a storage of this device could not be reached. A storage this device was never given stays 0 and is named. The JSON report has `exit_code`, `unreached_storages` and `storages_not_given`. A record missing on one of several storages is still only listed.
- Pairing: folders are granted only after the joining device has joined and published its own device record. Before, the grants were written before the answer was sent, so a device that was declined by a timeout or went away was left with access. A device that joins without reaching a storage, or too late, gets no folders and asks for them (`varsto folder request`). `varsto device list` names ids that hold access but never joined; nothing is revoked automatically.
- One service per device directory: a stopped or hung service no longer counts as absent. `varsto service run` takes a lock (`service.lock`) before it writes anything and keeps it until it exits; a second one names the holder and exits with code 73, and the tray starts no service while the lock is held. A service removes `service.json` only when the file names its own process. The supervisors know code 73: the systemd unit does not restart on it (`RestartPreventExitStatus=73`, written by `varsto service install`), the launchd agent waits for the lock instead of exiting, and the macOS menu bar and Android apps ask again after a minute. The service waits at most 60 s for another process using the device directory, then reports which and tries again later.
- Linux tray: it starts the systemd user unit, when that serves the same device directory, instead of a child of its own, and a child it does start quits when the tray dies, so that no orphan service is left behind. A silent service no longer holds up the menu, and a tray that cannot show an icon keeps looking after the service instead of exiting.
- `varsto update --daily --check` no longer offers the daily build that is already running when its binary was installed by hand (a macOS disk image): the build id is now compiled into daily binaries.
- Linux: with a service that runs without a login (systemd linger),
  `varsto service remember` now keeps the passphrase with `systemd-creds`
  before trying the desktop keyring, so the service unlocks at boot. A service
  that found only a locked keyring unlocks once the keyring opens at login.

- On a phone and other narrow screens, tapping a file now shows its details in
  a sheet over the lower part of the list instead of below the whole list. The
  Back button closes it.

- `varsto storage remove <name> --delete-data` trusted the ledger alone: a storage that had lost or changed its copies did not stop the deletion. The copies elsewhere are now checked first, as before a drain, and the data stays when one is missing.
- Data loss with one directory or bucket configured under two names: `varsto storage remove <name> --delete-data` deleted the only copy, and draining the name with nothing recorded on it reported that it held nothing Varsto needs. Both are now refused; remove one of the names without deleting data.
- Commands that ask the running service no longer fail at once when it is busy: they ask again for up to 30 s and then say what it is doing. A list of folders asked for just as a sync part ended is no longer answered "busy".
- Data loss when a storage lost packs behind Varsto's back: draining a storage dropped its packs on the strength of the ledger's record of another copy, without looking whether that copy still existed, after which freeing a file succeeded and the file could no longer be fetched. Every removal now checks the copies it relies on right before it removes anything (present and long enough; read back and hashed on a storage marked untrusted; present on cold storage): drains, moves (data, staged and trash moves), freeing files, dropping cached blocks, removing import, GoPro and torrent sources, and garbage collection and repair (which now read back the packs they write). A copy that does not check out does not count (a drain counts only the copies that check out against the folder's rules, and is not held up by one it cannot check), two names of one directory or bucket count as one copy and never as the copy being removed, and the reason is shown; the refusal to free a file says what helps (`varsto repair`, reconnecting a storage, or a sync). New `varsto storage untrusted <name> [--off]`; `server invite` marks its storage untrusted.
- A member of a shared folder could make a real copy look gone: its drop of a pack it had also claimed on a storage cancelled every claim there, the owner's too, and garbage collection, moves and drains then deleted with no copy left. A member's drop now cancels only members' claims on a place no device of the vault claimed or checked. A member's claim or check also no longer lets another copy go (free, drain, move, removing import, GoPro and torrent sources) and never makes a copy independently verified; it still counts for sync and download.
- Replicas could hurt data safety: a replica's claims were accepted on any storage name (also a real storage's or another replica's), its own check of its own copy counted as independent, and freeing files and draining a storage accepted a replica claim as the last copy. Replica claims now count only on `replica:<its id>`, only after a device of the vault approved the replica, and a replica copy never lets another copy go (that would need one of your devices to read it back itself, and none reads a replica's copy). Replicas were also enrolled automatically from their request.
- A replica and a vault in the same device directory shared the ledger directory and `clock.json`, and `varsto reset` removed only some of the replica's files; the replica now lives in `<device dir>/replica/`, which `varsto reset` removes whole (its copy directory stays).
- `varsto replica token` prints only the token on stdout (the explanation goes to stderr), so scripts can capture it.
- The service's device check, run up to once a minute between syncs, read every membership record from each storage every time, which on an idle device added up to gigabytes a day. It now lists the record names and reads only when a storage shows a new one (or one it did not give before), and once an hour; the peer records are read only when their names change ([spec section 73](docs/spec/alpha-0-format.md)). A storage that replaces the bytes of a record under its old name is now noticed at the next sync or hourly read instead of at the next check. Sync rounds read the records as before.
- The device check now waits on the same device conditions as a sync (a camera's Wi-Fi, a hot phone, roaming, the data saver); it consulted none before.
- The debug line about a record that is not kept locally says what is wrong with it.
- `varsto status` and the interface no longer present an old status as current: the service renews the kept answer after each sync round, before a long job when the device directory changed (also by another process) and when a page asks during a sync; the command line reads it itself when `VARSTO_PASSPHRASE` is set and otherwise says how old the answer is.
- First sync in the interface: "busy" answers are no longer written to Activity or name internal requests; a page opened during a long sync shows the status from when it started instead of blank counts; the visualization says it is busy instead of locked; a folder being scanned or uploaded no longer reads as empty; a policy is not shown green before anything is stored; uploads show the time left; the setup forms suggest the computer's name as the device name.
- A change to a file now syncs its own folder, two seconds after the last change. The service used to forget which folder had changed and synced every folder each time. A round that does cover every folder takes the changed ones first, and a round of one folder leaves the interval round where it was.
- A peer that stops answering (a hung process, a sleeping computer) no longer holds a sync round for a minute. The exchange with peers that starts a round and the change notices wait 4 seconds for each; a peer that takes longer rests for a minute, doubling up to ten, until it answers, is heard on the network, makes a request of its own or you sync by hand.

### Changed

- The Danish translation (interface, tray, Android, website and blog) was reviewed and largely rewritten to read as natural Danish.
- Website: the front page is calmer. The drifting glyph field, the glows, the light round the product window, the spotlight on the cards and the scroll animations are gone; the cards are flat like the app's, and the headline is smaller. Only the marking of your own system in the download row remains.

- Quieter idle service: the check for new devices between syncs now backs off to every three minutes instead of every minute (each check read about twenty small records from every storage; a peer's news, a LAN beacon or a knock still wakes it at once). The log writes the unchanged letters line, a repeating "device check failed" and the repeating "another device answers at our public address" line once, not every few minutes, so the size limit keeps more useful history.

- A device that joins or comes into reach during a long upload gets the files from the uploader at once ([spec section 79.7](docs/spec/alpha-0-format.md)). The service's sync round stops at a safe point when its look for new devices and peers is due (a new LAN device, or every 3 minutes), looks between the parts, rebuilds the peer table and tells the peers; the stopped push has published the file list, and the rest of the upload goes on with the new device as a peer. Before, the check waited for the round: a phone paired a few minutes into a 90-minute first upload saw the folder empty until the upload ended.
- Peer-to-peer first ([spec section 79.5](docs/spec/alpha-0-format.md)). A download asks a peer in reach for every block before any storage; a storage is read only for a block no peer gave (or while the peers rest after "not here" answers). Before, a storage that answered faster took a share of the blocks, so blocks a peer on the LAN held were read from the cloud again.
- A block several devices hold is uploaded once. A push leaves the upload of a file to another full device that holds all of it, goes first as the uploader (a computer before a phone, then the lower device id) and answers over peer-to-peer at that moment; the push uploads it itself when that device does not answer, when the order is not known (no published device details), or after 6 hours (wall clock, kept across restarts). A device that goes first and receives a file while the sender is already uploading it still uploads the rest as well. Nothing is counted as stored before a storage holds it: status, policies, free, drain and garbage collection see no storage copy meanwhile. Before, a device that received a new file from a peer during the sender's upload uploaded the same blocks again over the same internet link. `PushReport.files_left_to_peers` counts such files. Lab scenario `offline-lan-first-one-upload`; test `tests/lan_first.rs`.
- A slow storage no longer holds up local changes ([spec section 79.6](docs/spec/alpha-0-format.md)). With peers in reach and a hot storage that answers at least 4 times slower than another (and 0.25 s or more per listing), a sync round first publishes local changes to the fast storages and tells the peers, then runs the full round with every storage as before. Before, two rclone SFTP storages at about a second per request held a new file back from a phone on the LAN for about a minute. Test `tests/slow_storage_round.rs`.
- Docs: the release key was described as kept offline; during the alpha it is held by the maintainer's tooling on the build machine, and the offline ceremony starts with the beta. New [docs/release-key-ceremony.md](docs/release-key-ceremony.md): making new release keys on an offline Raspberry Pi, how installed copies move to them (one transitional release signed with the old keys and carrying the new ones; the updater has no key list), signing there, and key loss.

## [0.0.1-alpha.18] - 2026-12-12

### Breaking

This release is the first tagged one with records format 4. It cannot read what earlier alphas wrote, and they cannot read what it writes. This is still an alpha: not for production data.

- **Records format 4.** Signed records are Ed25519 + ML-DSA-87 and the hybrid KEM is X25519 + ML-KEM-1024 (they were ML-DSA-65 and ML-KEM-768); a record of format 3, a classical-only record and any key, signature or ciphertext of the old sizes is refused ([spec section 88](docs/spec/alpha-0-format.md)). The storage layout number stays 3 ([docs/spec/format-versions.md](docs/spec/format-versions.md)).
- **Vaults made by alpha.17 or earlier are not readable.** Create a new vault (`varsto reset --yes`, `varsto init`) and add the folders again. The files in your storages are not touched, and nothing has to be downloaded or deleted by hand; there is no upgrade.
- **Rendezvous protocol 3.** alpha.17 and older clients no longer reach the rendezvous service at https://varsto.net/rv, and alpha.18 clients cannot use an older rendezvous server: update both ([spec section 93.9](docs/spec/alpha-0-format.md)).
- **The updater needs two signatures.** Release and daily files must carry both the minisign Ed25519 signature and the SLH-DSA-SHAKE-256s one; a file with only one of them is refused ([spec section 89](docs/spec/alpha-0-format.md)).
- Device-to-device connections use X25519 + ML-KEM-1024 with no classical fallback; HTTPS to storages and the rendezvous service offers the standard X25519MLKEM768 and falls back to a classical exchange ([spec section 90](docs/spec/alpha-0-format.md)).

### Known follow-ups

Nothing here has been audited.

- The `ml-kem` crate is built without its `zeroize` feature, so secret key material is not wiped from memory on drop.
- `slh-dsa` and `spake2` are pre-release crates that have not been audited.
- The beacon MAC key is vault-wide, not per device.
- `letterbox.json` is stored in plaintext while the vault is locked.
- The hybrid TLS handshake to Cloudflare R2 has not been verified against the real endpoint (an ignored test exists).

### Fixed

- A vault made by 0.0.1-alpha.16 or 0.0.1-alpha.17 (records format 3, same storage layout 3) is now refused with one message that says what to do, instead of an error per record ("storage format 3, not 4"). The check needs no passphrase and changes nothing: `varsto` commands, `varsto join` through such a vault's storage, the background service (it stays running and locked, logs the message and does not clean up the folder copies of a vault it cannot read) and the interface (`/api/state` field `old_format`; the unlock screen shows the message and a button to start over, the tray and the macOS menu bar say so). The message names `varsto reset --yes`, `varsto init`, a storage in a new directory or bucket, and that the old vault's recovery words still open it with 0.0.1-alpha.17. Translated into Finnish, Swedish, German, Spanish and Russian. New lab scenario `upgrade-from-alpha-17`.

- Rendezvous server (protocol 3 unchanged): lookups that keep coming from a few addresses or networks can no longer hold all 1024 places for answers on their way. When every place is taken, a lookup from a smaller IPv4 /24 or IPv6 /48 (or from a smaller address inside the asker's own group) takes the place of the largest group's oldest answer at once, at most four for one lookup; equal holders wait for the 10 s fair time as before. Peer and pairing slots now have a share per address group: 80 MiB for an address or IPv6 /64 (each slot counts at least 80 KiB; a real peer record is 70 448 bytes, so 1024 devices fit behind one address), 160 MiB for a /24 or /48, 320 MiB for an IPv6 /32; past it a new slot is refused `full`, nothing is evicted, and a device writing its own slot again at the same size or smaller is always taken (after roaming it stays counted where it was). One address can no longer write the 16 full tags that fill the lookup memory. New normative table of the server's limits in spec 93.10 and "Fixed limits" in `docs/rendezvous.md`.

- Storage approval: the `storage.request` event no longer carries the expected six words, so nobody holding the local API token on the approving device can read them from `/api/events` and answer without comparing anything. The approving side is now given the words nowhere (list, event, page, log). `POST /api/storage/share/answer` refuses a missing or non-boolean `approve` instead of reading it as a decline. Incoming requests are keyed by (requesting device, request id), so another trusted device cannot reuse an id to make the right words fail or to mark the real request answered; `approve` takes `<device>/<id>` when two devices published the same id. A request is refused when its creation time is more than a day behind or ten minutes ahead of the receiver's clock, and is never open longer than 24 hours from when the receiver first saw it, however often it is published again. Wording on both screens, in the command line and in the documentation now says the words are shown on the asking device and typed on the approving one. CI fails when rclone cannot be installed, and the storage-sharing tests fail instead of skipping when `CI` is set.

### Changed

- `varsto status` now says which format number it shows: `storage layout 3 records format 4` instead of `format 3`. The storage layout (`format_version` in `vault.json`, unchanged at 3) and the signed records format (4) are different numbers; see `docs/spec/format-versions.md`, "Two numbers". Doc comments only otherwise; no stored value changes.
- Storage format 4, core ([spec section 88](docs/spec/alpha-0-format.md)). Signatures are Ed25519 + ML-DSA-87 and the hybrid KEM is X25519 + ML-KEM-1024 (they were ML-DSA-65 and ML-KEM-768). New algorithm registry: a record's `sig_alg` (now part of the signed message) and the first byte of every `kem:` body (also in the associated data) name the algorithm; unknown, classical-only and format 3 ids are refused. Records are format 4 and a format 3 record is refused. There is no compatibility with format 3: vaults and records are created again. New key files are wrapped with Argon2id at 256 MiB on desktops and servers; phones and existing files keep the 64 MiB floor. Updated `ed25519-dalek` (3) and `curve25519-dalek` (5.1), which fixes RUSTSEC-2026-0620 and removes its `deny.toml` exception; `spake2` moves to its `0.5.0-pre.0` pre-release for that. The `ml-kem` and `ml-dsa` crates are unaudited.
- Transport with a post-quantum key exchange ([spec section 90](docs/spec/alpha-0-format.md)). Devices talk to each other only with X25519 + ML-KEM-1024 as the TLS key exchange, on a private-use code point, in pure Rust (`pqkx.rs`, RustCrypto `ml-kem` and the ring X25519 of rustls; no aws-lc, no C toolchain, no new dependency): a client or server without it fails the handshake, there is no fallback to a classical group between devices. HTTPS to storages, the rendezvous service and notification services prefers the standard X25519MLKEM768 and falls back to classical groups for servers without it. After the handshake every device-to-device connection is bound to the devices' hybrid K6 keys: each side signs the TLS exporter and both certificate hashes, and nothing is served before it verifies, so a stolen or broken certificate key alone gets nothing. LAN beacons carry a BLAKE3 MAC under the vault key of the epoch (`derive(K3, "beacon")`) instead of an Ed25519 signature; wrong-epoch and forged beacons are ignored. There is no compatibility with the previous transport. The `ml-kem` crate is unaudited.

- Pairing and rendezvous slot ownership are post-quantum ([spec section 91](docs/spec/alpha-0-format.md)). Pairing keeps SPAKE2 over the code and adds an ephemeral X25519 + ML-KEM-1024 exchange whose secret is mixed into the session key, so a recorded pairing plus the code no longer opens the bundle. The six words the two devices compare now cover the joiner's name, K6, K8 and ephemeral key; the offering device releases nothing until its person confirms them. A rendezvous slot is owned by a hybrid Ed25519 + ML-DSA-87 key: puts, deletes and control claims need both signatures and a classical-only one is refused (rendezvous protocol version 2; an older server or client does not interoperate).

- The offering device now enforces the six-word comparison when pairing. `POST /api/pair/answer` with `allow: true` is refused unless it carries the six words the joining device shows (`words`), compared in constant time with those of the received hello, and the page no longer receives the words, so the dialog asks you to type them. `varsto pair offer --yes` is gone: you type the six words, or pass `--words "<six words>"`; nothing admits a device without comparing them (spec section 91.1).

### Added

- Rendezvous protocol version 3 ([spec section 93.9](docs/spec/alpha-0-format.md), [docs/rendezvous.md](docs/rendezvous.md)). Not compatible with older clients or servers: update both. Every lookup, delete and control claim names the kind of slot it means, so a slot of one kind under a tag can no longer hide or stand in for another (an intro written under a contact card's tag hid the card and could offer a forged one for confirmation; one under a vault's tag stopped its devices finding each other). The server keeps cards, letters and device slots in separate memory, orders everything by arrival instead of the time a client states, shares each letter pool by client address and network (IPv4 address and /24; IPv6 /64, /48 and /32), and never takes one key's slot for another key's put: a key over its share or writing into a full pool gives up its own oldest slots, and otherwise the put is answered `full` (HTTP 507). A tag's budgets (writes, punch and relay requests, relay sessions and bytes) are kept per kind of slot. A tag's write budget is spent only by correctly signed writes and lookups are budgeted per address only (`--rate-tag-lookup` is removed). New server options `--max-card-bytes` and `--trusted-proxy`; the server refuses to start on loopback with `--no-trust-proxy`, and logs an error when a proxy it does not trust forwards requests, because all limits are counted per client address. The server reads the client address from the last entry of the last `X-Forwarded-For` line and tells a client of another protocol version `version`. `--max-bytes` now defaults to 512 MiB, so all slots together take at most 768 MiB. On the receiving device the list of seen letters and a contact's stored pair secrets are bounded. When the server refuses a card or a letter (`full`, or asked to slow down) or cannot be reached, Varsto says so on the Contacts page, in `varsto contact card` and `varsto letter list` and in the API (`last_error`, `next_try_utc`), and tries again after 3 minutes, then twice as long each time, up to an hour; a device with many contacts spreads its lookups over its cycles, server by server, so a server that lets only a few lookups through at a time still gets asked for every tag in turn, and one that keeps asking it to slow down or does not answer at all does not keep it from looking at the others: a server that is not reached is left alone for the rest of the cycle, a contact's card that could not be fetched is asked for again after a wait, and a cycle stops after 60 seconds on the network and says so (`varsto letter send` without the service no longer waits for minutes on a server that hangs). A server that begins an answer and then stalls is left alone for the cycle like one that does not answer; the own card and the receipts go out before the outbox, the outbox goes out one letter per server in rounds with a share of time for each server, so a contact's server that hangs cannot keep the card from being renewed or letters to other people from going out; a put whose answer broke off is reported as `broken_answer`. The server gives a lookup answer 120 seconds in all (30 without the reader taking anything), sends at most 8 answers to one client address at a time, and lets all answers on their way hold at most 128 MiB together, each blob counted once; at most 1024 answers are on their way in all; a lookup over a limit takes the place of the answers longest on their way once they have had 10 seconds. A server whose answers only trickle in is left alone after two lookups in a cycle. A large answer that is still arriving over a slow link when its time is up no longer counts against the server (an own intro tag filled by a stranger cannot stop the lookups of letters), and the Contacts page says when a server's answer broke off.

- Letters to any Varsto user ([spec section 93](docs/spec/alpha-0-format.md), [docs/api-letters.md](docs/api-letters.md)). Give someone a contact code (`varsto contact card`) and write to each other through the rendezvous server in the code, with no shared vault, folder or storage. A contact is unverified until you have compared six words with the person; a stranger's first contact waits in a quarantine of at most 20 until you accept it (`varsto letter policy contacts|quarantine|nobody`). A letter is plain text or a small formatted subset that the receiver sanitises again (scripts, event handlers, images and unsafe links are dropped). New rendezvous slot kinds `card`, `letter_intro` and `letter` with their own caps and tag binding; the server holds them in memory, the sender puts them again until a signed receipt comes. New commands `varsto contact …` and `varsto letter send|list|read|delete|quarantine|policy|sync|wait` with `--json`, the same as a documented local HTTP API (`/api/contacts`, `/api/letters`, a long poll `wait` and the event `letters.changed`), and a Contacts page with a plain or formatted-text editor in the desktop interface. Letters between your own devices (`varsto message`) are unchanged apart from a `format` field. Hardening after review: a removed device is never on a card, every device on a card proves it holds its key, a changed device set needs the six words again, tags are kept per slot kind (a squatted intro tag no longer blocks intros), letter memory has per-owner and per-address quotas with oldest-first eviction, the quarantine keeps what you mark (`letter quarantine keep`) and limits each key, blobs are marked seen only after they validate, and terminal escape sequences from other people's names and letters are neutralised in CLI output.

- Give an S3 storage to another device of the vault ([docs/storage-on-another-device.md](docs/storage-on-another-device.md), plan [docs/plans/share-storage-to-devices.md](docs/plans/share-storage-to-devices.md), spec section 95). Either side starts: a device that lacks a storage asks for it (`varsto storage request <name> [--from DEVICE]`), or the device that has it offers it (`varsto storage share <name> --to DEVICE`) and the other accepts, which makes the same request. The request carries a one-time key and six words shown on both devices; the device that has the storage shows the request on its Storages page (and in `varsto storage requests`) and sends the credentials when the person types the six words the asking device shows (`varsto storage approve <id>`, or the dialog of the card). The approving side is never given the expected words, so a page cannot echo them back; the engine compares what was typed. Nothing is typed and no passphrase is asked. The credentials travel sealed to the one-time key inside a record sealed to the asking device (new record kinds 40 `storage-request` and 41 `storage-grant`; the one-time key is X25519 + ML-KEM-1024 and the sealed body starts with the algorithm tag); a request lives 30 minutes by default and 24 hours at most, declining is letting it run out, and a grant works once. Only S3 storages can be given (never a directory, a pool, a transferrer, a replica or a member device), `allow_insecure_http` is not inherited, and the receiving device checks the bucket's vault and storage identity before it adds the storage. In an organization an administrator's grant is accepted by members, and a member may give only when members may add storages is on and only to a device of the same person. A secret kept only in an environment variable on the giving device is sent too. Desktop UI, Android UI and all five languages included.

- After a device is removed, every remaining device marks its storages that have credentials (S3), not only the device that removed it: the removed device may hold credentials only another device had. The Storages page shows a banner and a mark on each such storage with the button "I have replaced them" (`POST /api/storage/mark-rotated`); a directory, a disk pool and an rclone remote are no longer marked, because Varsto holds no credentials for them.

- The Android app updates itself. Settings, Updates: choose the channel, **Release** or **Daily** (the newest signed test builds: the daily build and the rolling fast build, whichever is newer), **Check now**, and **Install update**. The service looks every six hours (Daily: every half hour) and when the app opens, downloads the package on an unmetered network (or when you tap), and checks the signed list, the channel, the rollback line and the SHA-256; it never installs. The app checks the package name, version and signing certificate against the installed app, waits for a running sync to end, and installs with the system's package installer (no prompt on Android 12+ where allowed); a notification offers **Install**. `GET /api/update/status`, `POST /api/update` (`action`: check, download, resume) and `/api/update/settings` (`channel`) carry it. [docs/android-updates.md](docs/android-updates.md), [RELEASING.md](RELEASING.md).
- A folder's network rule has two choices on each device: **Sync over mobile data** (yes or no; a metered Wi-Fi or a hotspot counts as mobile data) and **Wi-Fi networks** (any, only the ones on a list, or every one except those on a list). Folders, "Sync settings…"; `varsto folder network <folder> [rule] [--mobile true|false] [--only NAME].. [--except NAME].. [--any-wifi]` (`any`, `wifi`, `default` and `ssid:<names>` still work); `POST /api/folder/network` takes the parts and a list of names. On Android a button asks, with the reason, for the location permission Android requires to show the Wi-Fi name, and adds the connected network to the list with one tap; on Linux the name comes from NetworkManager. A folder with a list waits while the name is not known. When Wi-Fi and mobile data are both up, the Android service is pinned to a Wi-Fi with validated internet (also its peer-to-peer socket) instead of riding mobile data, and the conditions report the network it really uses (docs/battery-and-mobile-data.md, spec section 87).
- Verification, the bit-rot check, repair and the other upkeep wait on a metered network on a computer too (a hotspot, a Wi-Fi marked metered), as they already did on a phone; and a check the service started stops at its next batch when the charger is unplugged or the network turns costly, instead of running to its end.
- Sync goes on peer-to-peer when no storage answers. A device that reaches no storage reads the membership and the folders' file lists through a full device of the vault it reaches (every record checked as when read from a storage) and fetches the new files' blocks from it; its own changes are signed and kept on the device (`state/pending-records3/`), served to its peers with its ledger batches and blocks, and uploaded to the storages once one answers. Two devices that both reach no storage exchange changes both ways. A device without a peer keeps working from its own copy of the membership instead of failing the sync. Spec sections 77.8 and 79.1.
- Updates need two signatures. Every release and daily checksum list (and the release manifest) now carries the minisign Ed25519 signature AND an SLH-DSA-SHAKE-256s signature (FIPS 205, hash based: it stays safe if elliptic curves or lattices fall) over the Ed25519 trusted comment and the file, and `varsto update` installs nothing unless both verify against keys built into the binary (`release-key-slh.pub`, `daily-key-slh.pub`; release and daily keys are not interchangeable). `varsto verify-release` checks both (`--slh-sig`). New signer `tools/varsto-slh` (key generation, signing), `scripts/sign-release.sh` and `sign-daily.sh` and the daily and fast workflows sign with it (new secret `VARSTO_DAILY_SLH_KEY`); `SHA256SUMS.slh` is mirrored by the daily sync. The SLH-DSA implementation (RustCrypto `slh-dsa`, pure Rust) is not independently audited, which is why both signatures are required. The public keys are in the repository (release key id `89e67bc070620913`, daily key id `83b1f2c227b0fe8f`; RELEASING.md, spec section 89). Older builds keep checking Ed25519 alone and ignore the new files.
- Device key rotation ([spec section 92](docs/spec/alpha-0-format.md)). `varsto device rotate-keys --yes` (and `POST /api/device/rotate-keys`) replaces a device's signing and key-exchange keys without changing its id: a device id is now the hash of the key the device enrolled with, and a new record kind (31, `device-key`) carries the new keys, signed by both the new and the old signing key, with a cut-off after which the old key signs nothing. The other devices follow the chain of keys, folder keys are re-sealed to the new key-exchange key, and the ledger is re-anchored by a checkpoint the new key signs, so history written under the old key still verifies. A rotation signed by only one of the two keys is refused, and a removed device cannot rotate. In a vault with other devices a rotation counts only after another device endorsed it (`varsto device endorse-rotation`), and two competing rotations freeze the device until one is endorsed; the cut-offs also cover the vault and folder epoch records and pin the record that ends each one. Until the endorsement arrives the old key stays fully in force. Key rotation is not recovery from a stolen current key (the thief can rotate first): remove the device. Residual: without an organization a thief holding the vault key can enrol a fake endorser; organizations restrict endorsers to administrators; single-device vaults are not protected. Not covered: devices of other people's vaults that share a folder, and batches fetched from peers under an old key.
- Phones save battery and mobile data ([docs/battery-and-mobile-data.md](docs/battery-and-mobile-data.md), spec section 87). File names and changes sync on any network; a folder's blocks follow its "Sync on" setting (Folders, "Sync settings…"; `varsto folder network <folder> any|wifi|default`), Wi-Fi only by default on a phone and any network on a computer. On mobile data a phone keeps the blocks of its new files until the next Wi-Fi and leaves other devices' new files waiting, without losing or overwriting anything, and serves no blocks to peers. Verification, the bit-rot check, repair, forwarding, drains, backups and restic wait for the charger and an unmetered network on a phone; a laptop on battery defers verification, the bit-rot check and repair. Under 15 % battery or with power saving only file names and changes sync, and a file whose blocks waited a day goes anyway on a network its folder allows; while roaming, with the data saver or when the phone is too hot, only what you ask for runs. Rules by Wi-Fi network name are refused for now. On battery a phone syncs every 30 minutes. The Overview says what waits ("Waiting for Wi-Fi — Files to upload: 3") with "Do it now". A GoPro import into a Wi-Fi-only folder keeps the files in its download directory until Wi-Fi, unless "Upload over mobile data for this import" is ticked (`varsto import gopro --mobile-data`). The Android app posts the network and battery to the service (`POST /api/device/conditions`); a Linux computer reads its own (`VARSTO_CONDITIONS=off` turns that off).

- A phone, or any device that cannot run yt-dlp or transmission, queues a YouTube or torrent import for a computer of the vault, and the computer runs it. On the Import page YouTube and Torrent have a **Run on** choice (the only way on a phone); `varsto import youtube <address> --on NAME` and `varsto import torrent <file or magnet> --on NAME` do the same, `varsto import jobs runners` lists the computers that can run imports and `varsto import jobs pickup` looks for requests now. The request is a new record kind (30, `import-remote`, spec section 86) that holds the request, the computer's answer (one job per request, also across two processes and a crash) and a row of the job for the asking device's list; only the address or torrent, the folder, the storage, the reserve and the copies travel, the computer uses its own download directory and settings. Storage names in a request are the asking device's. A request made offline waits on the asking device and goes out at the next sync round. The Import page also checks the whole job against the free space of the downloading disk before it starts (`POST /api/import/preflight`): the size of a `.torrent` file's job, the reserve, and into how many batches the batch planner will cut it, or that its largest file can never fit. Display only. [docs/youtube.md](docs/youtube.md), [docs/torrents.md](docs/torrents.md).
- GoPro import: `varsto import gopro` copies the media of a GoPro camera over its own Wi-Fi (`http://10.5.5.9:8080`, listed through Open GoPro, the older `gpMediaList` or the HTML directory index; ranged reads that continue a stopped copy) into a folder, in batches that keep the download disk above its reserve, each file leaving the spool once the folder's policy holds. A job is confirmed, and the Import page and a notification say "safe to erase the camera", only when every file was copied whole, the camera was listed again and its files' first and last MiB equal the copies', every block is on a storage and the policy is met. Nothing is deleted on the camera unless asked (`varsto import jobs delete-from-camera`, or `--delete-after-confirmed`), and then only files that are still what was copied. A phone with no storage in reach keeps the files and waits ("Waiting for Wi-Fi to upload"). The Android app joins the camera's Wi-Fi as a second network, relays it to the service, and keeps the password encrypted with a Keystore key; on Linux `--connect-for-me` joins it with `nmcli`, the password sealed in the device's secret store. Jobs are rows of `varsto import jobs` and `GET /api/import/jobs`; `GET/POST /api/gopro/settings`; [docs/gopro.md](docs/gopro.md), spec section 85. Tried against a fake camera only.
- Linux arm64 daily builds, static musl, beside the x86_64 ones: the app package `varsto-daily-linux-aarch64.tar.gz` and the rendezvous server `varsto-daily-rendezvous-linux-aarch64`. On arm64 Linux, `varsto update --daily` installs the arm64 package.
- Letters between your own devices, and between people who already share a folder. `varsto message send --to <device> --text <text>` (or `--from-file <path>`, `-` for standard input) seals the text to the recipient's device key (X25519 + ML-KEM-1024) and leaves it on a storage those devices already use. Only that device can open it. A storage, the sender's other devices, and anyone else who can list the bucket cannot. Other people's Varsto installations are not asked to carry the letter. `varsto message contacts`, `list`, `show` and `delete`, the Letters page, and `GET/POST /api/messages` ([docs/messages.md](docs/messages.md)). An inbox letter stays unread until it is opened. Deleting one removes it from this device and from the storages, and a later sync does not bring it back. A letter is at most 60 KiB (61 440 bytes of UTF-8, counted in bytes); a sync fetches only letter objects it has not read before.
- GoPro import recognises files you already have and does not download them again. Before a camera file is fetched, Varsto looks for the same name and size in the destination folder (at the job's path or under any path), in every other folder of the vault, and in an optional directory of earlier downloads (`varsto import gopro --already-in DIR`, `already_in` in `POST /api/import/start`, "Folder with files already copied from this camera" under Advanced on the Import page; for example the result of `wget -r -np -nH --cut-dirs=2 http://10.5.5.9:8080/videos/DCIM/100GOPRO/`). A copy counts only after the camera agrees: same size and the first and last MiB equal (ranged reads). A copy in the vault is not imported again; a copy in the directory is imported from there instead of downloaded; one that differs is downloaded and the difference is logged. The job row says "N already in Varsto, M taken from earlier downloads, K downloaded". "Safe to erase" still needs every file stored and the policy met, also for a copy found in another folder. [docs/gopro.md](docs/gopro.md).

- Android keeps Varsto running. The sync service holds a partial wake lock (30 minutes at a time, renewed) only while a sync, upload or import runs, asked through the new `GET /api/service/busy`, and none when idle; the app asks once, with an explanation, for the exemption from battery optimisation (a card on the Overview and one in Settings); a 15-minute WorkManager watchdog restarts the service when Android stopped it (and posts a "tap to start" notification where Android refuses a start from the background); the service writes an `alive:` line every five minutes, the app log does the same and logs every watchdog restart with how long the service was silent. The foreground service type is `specialUse` instead of `dataSync`: from Android 15 a `dataSync` service is cut off after six hours in 24.
- A phone joined to a camera's Wi-Fi (the GoPro import) pauses what needs the internet or the home network: sync rounds, uploads, downloads and upkeep wait with "Paused while connected to the camera", mark no file unavailable and count no storage as failed, and a round starts at once when the camera is let go. New field `camera_link` in `POST /api/device/conditions`, reason `camera`.

### Changed

- Long syncs let other requests in between files (spec section 94). A sync round that pulls gigabytes or uploads a camera folder on a slow link no longer keeps a phone's camera upload, file opens and buttons waiting until it ends ("Varsto is busy"): after at least 4 s of work and some progress it stops at the next file or block where everything done so far is recorded, lets the waiting requests have the engine, and goes on where it stopped. An upload whose push would carry the rest of a big folder stops for the round in turn. Nothing is uploaded or fetched twice, and a file uploaded into the folder meanwhile is merged as a local edit, never written over. Only the service's rounds and the push of an upload stop early; `varsto sync`, "Sync now", restic and internal steps such as a Strongroom conversion run to their end. A push waits only for the packs being written when it stops; on a slow link that can still take a while. `PushReport` and `PullReport` carry `yielded` when they stopped early; `Engine::sync_part` with a `SyncCursor` goes on with a sync that stopped.
- Draining a storage downloads as little as possible (spec section 44, "Upload first, download last"). Packs whose blocks already have their copies elsewhere are only dropped, first and in every run. For the others the devices that hold the files upload the missing blocks to the replacement storage from their own files, as ordinary sync uploads (the drained storage takes nothing new, so every device's next sync does it, and the driver pushes its own folders at the start of a run), and the pack waits, unread, until the copies appear and then is only dropped. Only a pack with a block no device holds (freed or selective files, a version only the trash or history keeps) is copied whole from a storage, from the cheapest holder by known egress price; packs wait for other devices' uploads at most 3 days without progress. `varsto storage drain --plan` and the Drain dialog show how many blocks are uploaded from devices' files and how many packs are downloaded; `storage drain status`, `GET /api/storage/drains` and the storage row show packs dropped, packs waiting for uploads, packs and bytes downloaded.
- A sync round reads each vault record and listing from a storage once. The membership, device, folder, grant, epoch, revocation, storage-id, placement, request, escrow and organization records were read at the round's start, again at every folder's pull and again in the upkeep steps (forwarding, mailbox, drains, moves); over mobile data that was most of a phone round's storage time. Now `get`, `list` and `list_after` under `vault/` and `org/` (not letters or blocks) are kept for the round (`round_records`, the service's sync plus its upkeep) and dropped when this device writes or deletes under the same prefix, when the storage list or a secret changes, when a request is waiting for the engine between upkeep steps, and after five minutes, so a revocation or an epoch published by another device during a long round is seen within that time. Errors are never kept. The storage's identity is still read each time. A cache hit never counts as the storage answering. A two-folder pull round on a computer made 95 record reads before and about 50 now, none of them repeated apart from the identity.
- Camera upload on Android: the switch "Only on Wi-Fi" is gone; the camera folder's "Sync on" setting decides when the photos' blocks go (Wi-Fi only by default, also for those who had the switch off). "Only while charging" stays and is honoured as before. Photos are taken into the folder at once on any network. In a folder kept encrypted on the phone, the blocks of an uploaded photo are freed once a storage holds them, also when that is later.
- A pull reads the other devices' new records before it tries again the files that waited, so a file whose blocks were uploaded late (held on a phone, or by a full storage) comes with the next sync instead of the one after.
- On a phone, Letters is in the bottom bar with its unread count, instead of under More.
- Licence: Varsto is now open source under the GNU Affero General Public License, version 3 only (`AGPL-3.0-only`, [LICENSE](LICENSE)), with additional terms under its section 7 ([LICENSE-ADDITIONAL-TERMS.md](LICENSE-ADDITIONAL-TERMS.md)): modified versions keep the notice "Based on Varsto, https://github.com/janttsu/varsto" and are marked as changed, copies may be conveyed through the Apple App Store, and no trademark rights are granted. Releases up to 0.0.1-alpha.17 remain under the PolyForm Shield License 1.0.0 they were released under. Contributions are accepted under the [contributor licence agreement](CLA.md). Every source file's SPDX header, the crates' `license`, NOTICE, TRADEMARK.md, CONTRIBUTING.md, the README and the website say so. `varsto --version` (and `varsto-window` and `varsto-rendezvous --version`) print the notice on a second line, and Help has an About card with it.
- A peer reached through a relay (another device or the rendezvous service) does not stay relayed: its direct routes are tried again in the background a minute after the relay won, then at growing intervals up to five minutes, and at once (at most every 20 seconds) on a sign of life or a newer peer record. A direct route that answers replaces the relay for the next request. A relayed route is dropped when the peer's addresses change. A working direct route is never raced again.
- `varsto p2p status`, `GET /api/p2p` (`paths[].tried`) and the P2P page say why a relayed peer is not reached directly, for example `relayed via rendezvous (direct: quic after a rendezvous punch: ...; tcp 192.168.1.5:17893: not on our network)`, and why an unreachable one failed. A failed rendezvous punch is logged at info level.
- CI and infrastructure: a fast Android channel. Every push to `main` that touches the app builds a signed arm64 APK (no emulator, no x86_64) and publishes it within minutes to the rolling pre-release `fast` (`varsto-fast-android-arm64.apk`, `latest.json`, `SHA256SUMS` and a `SHA256SUMS.sig` made with the daily key and marked `channel:fast`, so it cannot be replayed as a daily list). Pull request CI runs are cancelled when a newer commit is pushed; main, tag and daily runs are not. [RELEASING.md](RELEASING.md), Fast Android channel.

### Removed

- The migration of alpha.16's clear `share-request.json` and `org-request.json`: only the sealed `share-request.enc` and `org-request.enc` are read. A device that still has a clear request file must request again. `reset` no longer lists the old file names.
- Dead format-2 code in `varsto-core`: the `record_shim` module and the unused pack helpers (`byte_groups`, `group_by_pack`, `read_members`, `Caches::record_pack`, `has_work`, `location_on`, `clear_place_sources`). Nothing referenced them.

### Fixed

- A change made while no storage answered (trash settings, notes, access times, thumbnails) could be lost when it took a number the storage already held from an earlier change of the same device: it is now numbered after everything the device wrote, and one that still finds its number taken is written again under a free one instead of being dropped. Records kept on the device are copied to the storages even if the list of pending copies was lost or overflowed. Trash settings can be changed while no storage answers.
- Every sync failed in milliseconds with "no storage could be reached to read the membership: every storage is down or resting in this run" once a storage rested after a network error, even with the home device reachable over peer-to-peer.
- A failed name lookup (DNS) no longer holds a sync up: the storage is left out of the round at once (nothing waits or asks again while the sync runs) and rests 30 s, doubling up to 4 minutes while the lookups keep failing, so a short loss is over soon and broken DNS does not cost every round. With no network at all (the device's conditions) storages are not tried and nothing is warned about; an outage is one warning when it starts and one line with its length when the storage answers again, instead of a warning per call and round.
- Relay registration no longer dials an address that never answers (an address on a VPN subnet) every time: the address that worked last goes first and one that failed three times in a row is tried every 30 minutes or less often. Moving to another network ends those demotions. The NAT self-probe is skipped when STUN reports the public address and port of another device of the vault (a full-tunnel VPN home), instead of meeting that device's certificate and logging it.
- Import page on phones: the source cards (Local folder, git-annex, Cloud drive, Torrent, YouTube, GoPro) had a fixed 44 px height from the phone button rule, so their title and description spilled over the next row; they now grow with their text at every width. `scripts/test/import-cards.py` checks it at seven widths in both colour schemes.
- An import started, or an action on an import job pressed, while the vault was locked ended as "Failed: the vault is locked"; the run now waits ("Waiting for unlock") and goes on by itself after the unlock, and a job keeps its download directory and progress.
- Saving the GoPro settings (the page does it every 30 s while the camera is out of reach) made a failed row "GoPro settings" on the Import page whenever the vault was locked, and a new one after each dismissal. It is no longer an import and never has a row.
- The progress strip under the top bar no longer runs off the right edge on a phone: it wraps, and its full text is its tooltip.
- The Overview's policy alert no longer ends sentences with two periods and has one folder per line.
- GoPro cameras older than HERO9 (HERO7): a camera that drops the connection on an interface it lacks (Open GoPro) is asked the next way (`/gp/gpMediaList`, then `/videos/DCIM/`) instead of being treated as away; it is kept awake during a download with `/gp/gpControl/status`; connections are not reused (a pooled one went stale and ended a step); a window that breaks off is asked for again three times before the step ends. On Android a lost camera network is joined again by the app itself (the page sleeps in the background) and the Wi-Fi radio is held at full speed while the camera is connected.
- Pages show their data while a sync runs. Right after a service start a sync already holds the engine, so `/api/status` and the other reads had nothing kept and answered "busy": the Files page showed no folders at all, only "Add folder". Now `GET /api/folders` is answered from the folder list the running job started with (stale-marked, never wrong about which folders exist), and the last answers of the summaries (`/api/status`, devices, policy, storages, ledger health) are also kept in `state/readcache/` and used, stale-marked, while the engine is out (a kept status that lists other folders is not used; any change or lock empties the directory; no file names are written). The interface never draws a busy answer as an empty state: Overview, Files, Storages, Policies and Letters show "Varsto is busy fetching changes; the list appears in a moment." and ask again every 3 seconds, and a busy file listing says so instead of "This folder is empty" (English, Finnish, Swedish, German, Spanish, Russian).
- `POST /api/device/conditions` (and `GET`) no longer waits behind a sync: it is answered on its own thread without the engine (`conditions: not posted: timeout` 231 times in a day on a phone; the service then ran on stale conditions).
- Android no longer logs "no best-network callback: Cannot request network with VALIDATED" at every start: the request asks for internet that is not a VPN and checks `VALIDATED` in the callback, so the network under a VPN is found on Android 12+.
- Android video thumbnails back off (a minute, doubling to an hour) when the service refuses or a storage is out of reach, per file and per round, instead of posting the same file every 60 seconds for a day (186 times, HTTP 400).
- The logs can always be shared, even when Varsto hangs. Android: the foreground-service notification has a **Share logs** button, the app icon a long-press **Share logs** shortcut, and Settings, Logs, "Save log bundle" uses the same native path. It collects the log files, the end of `service.log` and `restic-run.log` and an `about.json` straight from the vault home into a `.zip` and opens the share sheet, in a process of its own that needs neither the service, HTTP nor the page (no keys, vault files or configuration go in). `POST /api/logs/bundle` is an engine-free route: it is answered on a thread of its own, never waits for the engine, a job or the state lock (the service's status is left out when the lock is not free), and `varsto log bundle` gives up on the service's status after two seconds instead of ten minutes. New [docs/troubleshooting.md](docs/troubleshooting.md), "Getting the logs when Varsto hangs".
- Camera upload no longer fails while Varsto is busy. A sync round, trash, mailbox, scrub or another job that has the engine used to abort the scan with an error ("Varsto is busy ...", 155 times in one phone's log) and left the upload waiting up to five minutes for a 400. The Android app now keeps the status "Waiting for Varsto to finish its other work" and retries within the same scan, after 15 s and then at twice the wait up to 2 min, with one debug line per wait. `/api/upload` waits 10 s for the engine before it reads the body and 60 s to put the staged file in place, then answers 503 with `Retry-After: 15` (nothing is lost; the phone still has the original) instead of 400 after 300 s.
- docs/torrents.md no longer says the torrent import is "not in a release yet": it has been in the releases since 0.0.1-alpha.16.
- A device downloading a folder no longer looks stuck: the pull's activity task carries the bytes of every file the pull fetches (sizes from the manifest), so `percent` and `eta_utc` are set, plus `files_done`/`files_total` and the current file's `file_done`/`file_total` (new optional fields of `GET /p2p/activity` and `GET /api/activity`; older readers ignore them). A transfer whose amount is not known says `size_unknown` instead of a silent `total` 0. A transfer that moved no byte for 60 seconds while bytes are left shows `stalled_since_utc`, with `stall_reason` (`storage_unreachable`, `disk_away`) and `stall_on` when the storage health or a pool disk tells why; its rate and finish time are then cleared. `varsto activity` prints "file 3 of 14, 30% (2.1 GB of 6.9 GB), ..., STALLED: no data for 3 min (waiting for storage «box»)", and the interface shows "file 3 of 14 · 2.1 GB of 6.9 GB · about 12 min left" and a stalled bar (English, Finnish, Swedish, German, Spanish, Russian). Spec section 32.
- An address that leads back to this device (a router that sends its own public port back in) is recognised in the handshake: the pinned check fails with `SelfAddress` when the other end presents this device's own certificate, the address is not dialled again, and the peer is no longer shown as "connecting" (a certificate refusal) because of it. A stranger's certificate still counts as a refusal as before.
- The Peers page and `/api/p2p` (`paths`, `rendezvous`) now show the peer table in use as it is when asked. They showed a copy made at the end of the service's last round, which a sync asked for through the service's API (`POST /api/sync`) never updated: a peer that sync reached through the rendezvous relay stayed `unreachable`, and `relayed_peers` stayed low, until the next round. Such a sync now also updates that copy when it ends.
- Opening a device directory of 0.0.1-alpha.15 (storage format 2) gives the storage format message again ("Recreate the vault") instead of the records format 3 message meant for 0.0.1-alpha.16 and .17, whose check now only looks at vaults of the current storage layout.
- Relay sessions and the rendezvous rate limit: a device now keeps at most three relayed sessions asking at once per vault (two per peer as before; the server allows four per vault), and a `relay` request the server refuses as `rate_limited` is asked again after a growing, jittered pause within the existing 30 s wait instead of failing at once. A refusal that lasts ends in a clear error when the wait is used up; direct, LAN and offline sync are not held up.
- Sync over the LAN while every storage is away: a device now keeps its own copies of the map and manifest records it writes (`state/own-records3`) and hands them to peers that ask (`/p2p/records/`), so a device that missed some of them while a storage answered still catches up from it. Before, only records sealed while no storage answered were kept, and a peer that had not read the earlier ones could not apply the newer ones. The copies are pruned below the newest base with the storages' copies. Records written before this version are not copied; the next base brings the stream up to date.
- Sync over the LAN while no storage can be reached: a device that hands its records to a peer (`/p2p/records/list/`, `/p2p/records/get/`) no longer asks a storage it already knows to be down or resting, and a storage that fails while it answers a peer is marked down for the following requests. Before, each of the peer's list requests waited for the dead storage's timeout (about 20 s each) before the device answered from its own copy, so a two-device sync with the WAN cut took minutes.

## [0.0.1-alpha.17] - 2026-11-22

The storage format is unchanged from alpha.16. Vaults open as they are and do not have to be recreated. This is still an alpha: not for production data.

### Added

- Push notifications to your phone through ntfy, Pushover or Telegram ([docs/notifications.md](docs/notifications.md)). Add a channel in Settings (a guide for each service, a test message, a choice of what it receives, an option to leave folder, storage and device names out) or with `varsto notify`. Alerts (storage problems, low space, fewer copies than a policy asks, damaged data, failed or overdue backups, requests waiting for you) are on by default; finished backups, new files and a daily summary are opt-in. The channels are a device-local file with the tokens (`notify.json`, mode 0600, never synced). Messages are not end-to-end encrypted on their way through the service. Failed sends wait in an outbox and are retried, also after a restart; repeats are dropped for six hours and a channel gets at most 20 an hour. The settings work while the vault is locked.

### Changed

- Application identifiers use `net.varsto.app` (Android and macOS), `net.varsto.app.ios` (iOS) and `net.varsto.app.alpha` (the unsigned macOS alpha). An already installed app keeps its previous identifier until it is installed again; its vault is not moved.

- A pull copies the blocks this device already has instead of fetching them: the unchanged blocks of a changed file come from its previous version on disk, a renamed or moved file or directory from the old files (or their trash copies), and duplicate files fetch each distinct block once. Every block read locally is checked against its chunk id; one that does not match is fetched. A directory that a remote deletion or rename leaves empty is removed. The pull report counts the copied blocks in `chunks_reused_local` and `bytes_reused_local`, apart from `chunks_downloaded` (spec section 84).
- The daily workflow signs with the daily key from the `daily` environment, which GitHub hands only to runs whose workflow ref is `main`: a manual run from another branch runs the build jobs, and GitHub refuses the package job before its first step. The repository's `main` branch is protected by a ruleset (no deletion, no force push, changes only through pull requests, no bypass), so the workflow token cannot push to it. Both settings are made by hand (ops/site/README.md).
- Website: the alpha warning is marked so a search engine does not quote it. Page titles and descriptions name the product and the document. The home page, the docs index and the older release notes point developers at the GitHub repository.
- Readers help each other: a device pulling a folder serves each file it has put in place to other devices at once, not only after its sync ends, and block requests are shared between the peers that hold the blocks by their speed and the requests each has in flight, instead of all going to the first one; a peer that lacked the blocks is asked again after a short, growing wait (spec sections 15 and 77.8).

### Fixed

- Reserving Lamport values in `clock.json` holds `state/clock.lock` across the read, the raise and the replace. Two processes on one device (the command line and the background service) can no longer keep the same reservation and hand out the same value (spec section 6).
- Two devices writing one vault or folder epoch number no longer stop signing until a manual choice. A device that sees both records keeps the greater issuer id (epoch records carry no Lamport time) and adopts that record. `varsto device resolve-epoch` and `varsto folder resolve-epoch` still replace the choice. A removal whose number was just taken is retried on top of the adopted epoch (spec section 58).
- After a device is removed, `varsto status` and `varsto device list` name every storage whose credentials that device could still use to delete ciphertext. `varsto storage mark-rotated <name>` clears the warning once the credentials have been replaced at the provider. Varsto does not change the credentials itself.
- On a case-insensitive disk, two paths that differ only in case or Unicode normalisation get the same local names whichever one is written first: the NFC spelling wins a tie, then the smaller original path keeps the plain name and the other is ` (2)`. A subdirectory whose case sensitivity differs from the folder root is named in the log.
- Unclaimed packs are deleted after 48 hours (24 hours when a local storage is under 10 % free), not after 7 days. A push, import or backup whose map record is not published deletes the packs it just wrote. A repair whose batch was not sealed does the same. A seal that fails after the map record was published keeps the packs, because the claim events stay and the next seal names them. `varsto gc orphans` deletes unclaimed packs immediately.
- The first connection to a device that has not yet read this device's certificate is shown as connecting and tried again at once. A later refusal waits a few seconds and is shown as unreachable. A refusal still counts when another route was only resting or had not been asked, so a device that has never answered does not wait a minute and then up to 15 minutes. While that first sync is running, a folder that still lists no files is shown as fetching, not as an empty folder that is already done.
- A pull that fails no longer publishes deletions of files this device has not read. Local additions and edits are still pushed. The next pull fetches copies the other devices still have before a missing file can be published as deleted.

- `varsto org request` keeps the request's private keys (the key-exchange key and the device signing key) sealed under the device's passphrase (`org-request.enc`) instead of in clear in `org-request.json`, as `share request` now does. The command and the setup card's "Show my request code" ask for the passphrase, and `org join` needs the same one. A request left in clear by alpha.16 is sealed and the clear file removed by the next command that reads it.
- Backup retention never removes the newest snapshot of a backup, whatever its age: with a lost source directory (or a device that took no newer snapshot) the last snapshot used to expire on time and its blocks were collected, leaving nothing to restore. Stopping the backup lets the last snapshot expire as before (spec sections 31 and 77).
- The log scrubber cuts a secret the way `Debug` prints an optional or wrapped value (`password: Some("…")`, `password: Command("…")`); it used to cut only up to the quote and leave the value in the line. The transmission RPC settings no longer print their password in `Debug`.
- The passphrase the device keys are unlocked or saved with is registered with the log scrubber on every path (the service unlocking from the system keyring, the interface's unlock, init and join), and so are the device signing key and the folder K11 keys (by keyed hash) and `VARSTO_RECOVERY_WORDS`, `VARSTO_MCP_KEY` and `VARSTO_TRANSMISSION_PASSWORD` from the environment. Before, the service ran for days with no passphrase registered.
- Files that arrive from another device keep the modification time their writer recorded; they used to be dated when they were downloaded, so tools that go by the date (make, photo managers, backups) saw every pulled file as new.
- A download or a write through the engine that fails no longer leaves its `.varsto-tmp-…` or `.varsto-upload-…` file with part of the content in the folder, and a scan removes such files that a stopped process left once they are a day old (only Varsto's own temporary names, never in a backup's source).
- Fetching, freeing, writing and moving a file, the folder mode, selective sync, the deletion guard, confirming or discarding held deletions, reverting and overriding take the device directory's lock as a sync does, so a command and the background service no longer undo each other's changes to a folder's state or the configuration. Recording that a file was opened is left out while a sync of another process runs, instead of waiting for it.
- Membership: a removed device's folder records, grants and escrow count only up to the first sequence number it had left empty, so it can no longer fill a gap below its cut-off with a backdated record after the removal.
- Membership: a member device of another vault applies a removal from the folder epoch record: grants and directories of an owner device that epoch removed, and the devices those name, no longer count, and that device starts no later epoch.
- Membership: a folder the remover could not re-key is re-keyed at the next sync of an owner device that holds its key, and every folder epoch lists a removed device that still takes part as removed. What the removed device already holds it keeps (spec 77.20).
- The import check that decides when a source may be removed applies the same "no own disk" waiver as the folder report: a folder on the default policy in a vault without a directory storage or disk pool no longer waits for ever for a copy on your own disks.
- `varsto recovery kit` no longer records the kit as printed when the printout lacks the recovery words or carries a fresh key no folder is escrowed under, so the recovery guide does not report a complete kit.
- Push notifications: when a channel fails, its queued messages wait together for the channel's backoff instead of one attempt per message per second.
- The file list no longer revokes a thumbnail's object URL while an image still shows it.
- `varsto share request` keeps the request's private keys (K6, K8) sealed under the device's passphrase (`share-request.enc`, Argon2id as `keys.enc`) instead of in clear in `share-request.json`, where a copy of the device directory taken while the request waited could read them and, once the owner approved, open the shared folder without any passphrase. The command and the interface's "Show my request code" ask for the passphrase, and `share accept` needs the same one. A request left in clear by alpha.16 is sealed and the clear file removed by the next command that reads it.
- `varsto recovery kit` prints the format 3 kit: the vault words and the recovery words, both word sets. It used to print the format 2 kit, whose text said the 24 vault words "read everything in the vault"; in format 3 they open device and folder names and the storage ledger only, so a person who kept that printout alone could not restore any content. The command asks for the recovery words (or takes VARSTO_RECOVERY_WORDS, or the copy `unlock --with-recovery-key` gave the service); a kit printed without them says RECOVERY WORDS: NOT ON THIS PRINTOUT in capitals and warns on standard error. `--shares` now splits both word sets (it used to split the vault words only, and could not be combined with `--recovery-words`), and `recovery combine` says that the key check tells which set the rebuilt words belong to. The Help page's recovery paragraph and the "Print the recovery kit" dialog say the same.
- The activity log's "holds no key" line has the same access button as the folder row (request access, show the six words, or sync), so a phone can ask for the folder from that line.
- The restic mirror root and the folders attached under it are created so only this user can reach them (mode 0700). A plain directory create followed the umask, so another user on the machine could read the plaintext mirror.
- Joining a vault reads the organization's manifest and adopts vault epochs and revocations only from its administrators. A roster member's revocation no longer opens the vault for a device that is joining.
- Pausing the background service now stops peer-to-peer as well: the listener, the LAN beacon, the rendezvous, the relay and the router mapping stop until the service is resumed, so a paused phone sends and receives nothing for Varsto. Before, only syncing stopped and peer traffic went on. A pause set by the user also survives a restart of the service (`<home>/service-paused`), as a phone stops and starts the service often; the short pause that `varsto disk` and import commands take for their duration is not saved.
- Thumbnails in the file list show on phones again: the service answers "busy"
  (503, with Retry-After) instead of "no thumbnail" when the engine is busy
  and the page retries; two requests at a time, a memory-only cache for
  re-rendered lists, no lazy-loading attribute.
- The default policy no longer reports a folder as violated in a vault without a disk pool or directory storage: the folder gets one warning that there is no copy on your own disks and how to add one (a policy set on purpose that asks for a copy at home is still held to it). The texts say "your own disks" (copies on devices were never counted) and "no copy" instead of "fewer than 1 copies"; on the Visualization page the reason shows under the bar of the "Is it safe?" card, the policy line wraps on phones, and the repair line no longer shows the key epoch.
- In a conflict that another device's version wins, the file here moves to its conflict copy only once the winner is downloaded. A winner that could not be fetched used to leave the path empty, and the next push published a deletion of it.
- A file that grows or shrinks while the scan reads it is no longer published with a size its blocks do not hold, which made every other device refuse the folder's whole file list; it waits for the next scan.
- With `permissions` off for a folder, a downloaded file gets this device's default mode instead of the mode recorded in the vault.
- A large pull from a peer no longer stops part-way after one failed request: the peer rested a minute and every block asked for meanwhile was reported unavailable without asking it. A peer that was answering now rests a second, doubling per failure, and a block no other peer has waits for one more try of it (spec 77.8).
- A sync right after a peer restarted asks it again instead of reporting every file unavailable: a newer peer record, a LAN beacon from it or an explicit sync ends its rest.
- Devices that are gone (their records stay in the vault) cost less: one that never answered rests a minute, doubling up to 15 minutes, and the head exchange asks up to eight peers at once, so they cost one timeout together instead of one each.
- `url` 2.5.8 is replaced by 2.5.9 (RUSTSEC-2026-0592, a stack overflow in `Url::origin()` on nested `blob:` URLs).

## [0.0.1-alpha.16] - 2026-11-04

Spec sections 72 to 83. Storage format 3: vaults of alpha.15 and earlier are not read and must be recreated; every device must run alpha.16 (alpha.15 refuses a format 3 vault with a message). This is still an alpha: not for production data. The Android package is now release-signed under a new key, so an installed debug build (alpha.15 or an older daily) must be uninstalled before the new APK is installed.

### Changed

- Storage format 3 ([docs/spec/format-3-design.md](docs/spec/format-3-design.md), spec 77; `FORMAT_VERSION` 3): a pack-level ledger, signed records, folder block maps, base + delta manifests, approval of joining devices and recovery escrow. The ledger claims packs of a few fixed sizes (256 KiB to 64 MiB, random padding, so a storage sees size classes only) instead of every block; each folder keeps a signed block map (block to pack and offset) per writing device; every published object other than a pack is a signed record that names the key it is sealed with; manifests, trash lists and snapshots are a base plus small deltas; folder keys reach a device only as a grant that an owner approved by hand (or that a pairing offer named), and every folder key epoch has a recovery copy under a second set of 24 recovery words; peers talk TLS only, with tokens bound to the connection, and compare ledger heads, so a storage that withholds or rolls back batches gets a warning (`varsto status`, the Help page, a notification); unreferenced blocks are freed by dead marks that every writing device acknowledges before a pack is dropped or rewritten. **Vaults from alpha.15 and earlier must be recreated (no upgrade path).** A format 3 build refuses a format 2 vault when it opens it, joins through its storage or adds its storage to a new vault, and says what to do (`varsto reset --yes`, `varsto init`, sync the files into the new vault); alpha.15 refuses a format 3 vault ("newer than this version of Varsto reads") and stays the tool to read an old one. The format reaches the daily channel first; the next release carries it ([docs/spec/format-versions.md](docs/spec/format-versions.md)).
- What changes when you use format 3: `varsto init` prints a kit with two word sets, the vault words and the recovery words. `varsto folder add` asks for the recovery words (a hidden prompt, `VARSTO_RECOVERY_WORDS`, `--recovery-file`, or the copy `varsto unlock --with-recovery-key` gave the background service) to make the folder's recovery copy; `varsto recovery escrow` writes a missing one later, and `varsto status` warns until then. A device that joins with the vault words sees folder names and holds no content: it asks with `varsto folder request`, an owner compares the six words and approves with `varsto folder approve` (also `requests`, `deny`, `members`, `role`), and the background service never approves; `varsto join --recovery-words` opens every folder that has a recovery copy. Pairing shows six words on both devices; the offering device asks whether they match and names the folders the new device may open (`varsto pair offer --folders A,B --role editor`). Sharing a folder with another person's device no longer uses a sealed token: `varsto share create` shows the owner's six words and `varsto share accept --owner-words` takes them. `varsto folder remove <folder> <device>` and `varsto device revoke` start a new folder epoch the removed device never gets. `varsto fsck`, `repair`, `scrub` and `trash upkeep` work on packs (`fsck --fix` copies missing packs whole); a deleted file's blocks are freed once every writing device has synced ("deleted blocks are freed once desktop has synced"). The interface follows in English, Finnish and Swedish: the recovery words in the add-folder form, the folder access card, the first-run page with the recovery kit, the rollback warning.
- `disk init` no longer runs `wipefs` before partitioning: `sgdisk -Z` and `mkfs.ext4 -F` replace the old table and filesystem, so wipefs need not be installed (spec 66).
- One storage that cannot be reached no longer fails a whole sync (spec 79.1). The first network error of a storage (refused or reset connection, timeout, unknown host, HTTP 502/503/504, an rclone remote that cannot be dialled) marks it down for the rest of the run and every later call to it answers at once; between runs it rests (30 seconds, doubling up to 10 minutes, kept in `state/storage-health.json`) unless `retry_storages_now` is called. The membership, ledger, folder records, uploads (one thread per storage of a target set), downloads (the next storage is asked), record writes (the storages that answer decide the number), thumbnails (best effort, never before the upload), snapshots and organization records go on with the storages that answer; a folder that fails is reported in its sync report (`error`) and the other folders still sync; what a storage missed is copied there once it answers. `status` lists the storages that are down or resting (`storages_down`), and the upkeep after a sync reuses the sync's ledger pull.
- A bad network costs seconds, not minutes: S3 calls get 5 s name resolution, 10 s connect, time limits that grow with the body (the old 600 s global limit made a 64 MiB pack fail below about 0.9 Mbit/s), three tries with backoff for reads, deletes and content-addressed or put-if-absent writes, and multipart uploads from 8 MiB where only a failed part is sent again (no one-request fallback); the conditional-writes probe no longer fails the write when the network is down. rclone calls pass `--contimeout`, `--timeout`, `--retries 1` and `--low-level-retries 2` and a stuck `rclone` is killed through its own process handle after a wall-clock limit. Failures of the network are a distinct error (`storage::is_network_error`). Typed host names resolve with a timeout, and joining checks the bundled storages in parallel with a short budget (spec 79.2).
- Peer-to-peer works without any storage: the peer directory (the other devices' addresses and certificate pins, from their signed peer records) is saved on the device and checked again whenever it is loaded, so opening the vault, unlocking and starting the service no longer list peer records on the storages, and LAN sync works with no internet. A storage that fails or lists nothing no longer empties the directory; a peer record publish that one storage refuses still reaches the others and is retried; storage identities are cached. Routes to a peer are tried side by side (the LAN first), and a peer's private addresses outside this device's networks are skipped. Slow links: peer answers time out only when nothing arrives for 30 s (no longer after 30 s in total, which failed large blocks below about 4.5 Mbit/s), relays pass answers on as they arrive, connect timeouts follow the measured round trip, STUN lookups wait at most 3 s, and peer-to-peer starts as soon as a device that started locked is unlocked. `varsto p2p status` without the service reads the records once and limits STUN (spec 77.8).
- Membership changes work offline and never fail because one storage is down. Every membership record (device, folder, grant, request, recovery copy, revocation) is signed and kept on this device first, counts here at once, and goes to every storage that answers; what a storage lacks waits in an outbox (`state/outbox3/`) that every sync sends, and `varsto status` and the status page say "N changes waiting to upload". Adding a folder, asking for one, approving, denying, changing a role, the folder grants of a pairing, sharing a folder and writing recovery copies work from this device's copy of the records when no storage answers (the pairing never waits on a storage). The recovery-copy check of `status`, the folder list of the pairing dialog and the members and requests pages answer from that copy instead of reading every storage on each poll. A new vault or folder key epoch still needs a storage that answers (the first one that does decides its number, no longer always the first storage), but its new key is kept on this device before the epoch record leaves it, and an epoch that stopped part-way is finished on the next open, so an epoch nobody holds can no longer happen. Accepting a shared folder that fails part-way leaves no half-made device behind (no `varsto reset` needed), and organization changes say at once that they need the storages. A ledger batch that a storage did not take is kept and pushed later instead of failing the action that sealed it (a fork of the device's own ledger still fails) (spec 77.6, "Offline").
- Local actions work when a storage is down: a local import no longer stops on a failed pull, the Trash page falls back to the cached trash, a missing thumbnail does not retry the storages for every picture, and writing, creating or moving a file (also MCP) returns after the local change with "upload pending" instead of an error. `VARSTO_RESTIC_TIMEOUT_SECS` gives the restic child an optional wall-clock limit (spec 79.4).
- The interface, the tray, the command line and MCP no longer freeze while a sync waits on a slow or dead link: no network work runs under the service's state lock. The sync round, the device check, the peer record, the disk check and every API request that works on the engine take the engine out of the state; meanwhile the service summary (marked busy), pause, lock, quit, settings and the update check answer at once, cached reads are served, and a read with nothing cached is answered "busy" after 2 s instead of hanging. A lock asked for during a sync takes the keys as soon as it hands the engine back. `GET /api/alive` is a liveness probe that never waits, so a busy service is no longer taken for a stopped one (no second service, no direct vault open beside it). The update check uses `--connect-timeout 10` and keeps its answer; `POST /api/update` installs in the background (`GET /api/update/status`). `/api/upload` receives the file before it takes the engine. MCP calls give up after 30 s with "busy, try again" and use the read cache. After a failed sync the mailbox, scheduled snapshots, restic, moves and disk suggestions still run, and the mailbox no longer needs the storages for the docked disks (spec 79.3).
- A device that has joined shows on the other devices within seconds (device list, peers and the first peer-to-peer path) instead of at their next sync: the service watches for new devices and rendezvous records with short gaps that back off, announces itself before its first sync and empties cached reads on the change (spec 73). A device is never its own peer: requests carrying its own id or certificate are refused and nothing is counted for itself in the traffic view.
- The daily channel record (`update-channel.json`) now carries the SHA-256 of the installed binary: `varsto --version` and `varsto status` name the daily build only when the running binary is that one, so a binary installed by hand never shows a stale build id, and `varsto update --daily` on such a copy installs the newest daily build instead of saying it is up to date (spec 67).
- A push builds one pack per target set instead of one per storage: the storages a block goes to (cold storages apart) get the same pack under the same id, as storage format 3 asks (spec 62, 77.2). A storage of the set that already holds a member builds its own pack; a pool without a disk takes nothing and does not stop the others.
- Lab (`scripts/test/lab`): every scenario checks format 3 artefacts (packs of exact size classes, signed records, recovery copies) and goes through request and approval where a device needs a folder; `upgrade-from-alpha-14` is now `upgrade-from-alpha-15` (an alpha.15 vault is refused, an alpha.15 binary refuses a format 3 vault, and the way forward works); new scenarios `format3-scale`, `approval-flow`, `recovery-escrow`, `rollback-warning`, `member-removal`, `gc-settling` and `mailbox-offline-disk`; `ledger-rollback` is in the default set again. `scenarios.py --list` prints the scenarios and `--check` is a self-check that needs no VM.
- Design of storage format 3 ([docs/spec/format-3-design.md](docs/spec/format-3-design.md)): the ledger claims packs instead of blocks, each folder keeps a signed block map (block to pack and offset), every record is a signed envelope with a signed key id, folder keys travel only as approved grants with recovery escrow, manifests, trash and snapshots become base + delta records, packs are padded to size classes, and peers exchange ledger heads to detect a storage that withholds or rolls back batches. Built by the entries below and switched on by the format 3 entry at the top of this list.
- Storage format 3, signed record envelope. The `format3` cargo feature of varsto-core (passed through by varsto-cli and varsto-ffi; on by default since the format 3 switch) adds `record`: the `SignedRecord` envelope with its kind table, stream names and `key_id` grammar, size-class padding, multi-part records, the acceptance rule and refusal counts, a writer and a stream reader (`docs/spec/format-3-design.md`, section 5). The format 3 switch (top of this list) uses it for every published object.
- Storage format 3, folder membership. `membership3` in varsto-core adds `device` records (K6 and K8 public keys, device id = BLAKE3 of K6), `folder` records with owner-only updates and per-device merge by stamp, `grant` records sealed to a device's K8 (folder keys and vault keys), folder epochs as signed `share-epoch` records with "two epochs under one number" held back until resolved, vault epochs and revocations as signed records, `request` records with a six-word fingerprint over K6 and K8, and recovery escrow of every folder epoch under the recovery key and K3₀ (`docs/spec/format-3-design.md`, sections 5 and 6). Data model; the commands and pages follow in the entries below.
- Spec: section 77 describes format 3 (enabled by the format 3 switch).
- Storage format 3, peers and transport (`docs/spec/format-3-design.md` section 8, spec 75). Peer records as signed records with the TLS certificate pin, head list and pushed storages; servers admit only certificates of accepted peer records (never their own); TLS 1.3 over TCP with the same pins (a plain HTTP client gets a TLS alert); request tokens keyed with the TLS exporter of the connection instead of a vault key; signed LAN beacons with sequence numbers; a pairing hello with the joining device's keys, name and six-word fingerprint, approval at the offering device and the vault key sealed to the joiner's KEM key; head exchange with signed batch envelopes as proofs, batch fetch from peers and the rollback warning rule. Used by the format 3 switch.
- Storage format 3, folder membership for people (`docs/spec/alpha-0-format.md` section 76). `varsto folder request | requests | approve | deny | members | role | remove <folder> <device> | resolve-epoch` and `varsto recovery escrow`, `recovery kit --recovery-words` (both word sets) and a `varsto status` warning for folders without a recovery copy; the same as local API routes (`/api/folder/requests`, `approve` which refuses without `fingerprint_confirmed`, `deny`, `members`, `role`, `remove` with a device, `resolve-epoch`, `/api/recovery/escrow`), the events `folder.request` and `folder.changed`, a Folder access card on the Files page (fi, sv) and the pairing question on the offering device (`/api/pair/start` with `format: 3`, `/api/pair/answer`). Approval always shows the device name and its six words and needs a yes; the background service only lists and announces requests. Builds without the `format3` feature (a development option) answer these commands and routes with "not available in this build".
- Android: the package is a release-signed APK, not a debug build, so an update installs over the previous one; `versionCode` follows the `0.0.1-alpha.N` version and the release build needs the `VARSTO_ANDROID_KEYSTORE*` signing variables from CI secrets. The daily download keeps its `varsto-daily-android-debug.apk` name.
- Rendezvous server: the default UDP port is 3334 (the production port), so a server can run next to a device that uses 17893 for peer-to-peer.
- Service: `varsto service stop` stops the systemd user unit, and the unit restarts only on failure, capped at five starts in two minutes, so a clean stop stays stopped and a self-update still comes back.
- Website: the how-it-works page describes storage format 3 (packs with size classes, block maps, signed records, grants, recovery words, device approval, base and delta manifests) in en, fi, sv and fr.

### Added

- A phone can ask for a folder it holds no key of. With storage format 3 a device that joined with the vault words sees a folder's name but cannot open it until an owner approves; that needed `varsto folder request` on a command line. Now the Files page marks such a folder "no access" and shows a **Request access** button (in the folder list, the attach list, the folder table and the folder's dialog); it asks the owners, shows the six words to read out to them and marks the folder "access requested" (kept across refreshes and restarts) until the owner has approved and the next sync brought the key, after which Attach works. Attach, and every other action that meets the missing key, now offers Request access instead of an error that names a command. The engine's "holds no key" messages name both ways. API: each `folders` row of `GET /api/status` has `has_key`, `access` (`member`, `none`, `requested`, `approved`) and, when the key is missing, `access_words`; `POST /api/folder/request` is unchanged. English, Finnish and Swedish.
- Joining by pairing no longer needs a storage to answer: when the new device cannot reach any S3 or rclone storage of the vault (a bad connection, a firewall), the pairing carries every vault key epoch (sealed to the new device like the vault key), the device is set up at once with the storage settings, and `state/pending-join.json` makes the next sync finish joining: check the vault and the key against the first storage that answers, add the storages, read the records and publish the enrolment. Until then a sync says "joining is not finished". A directory or disk pool that does not exist on the new device is still refused (spec 68).
- Devices find each other across networks through an optional rendezvous service (spec 83, [docs/rendezvous.md](docs/rendezvous.md)); the default is `https://varsto.net/rv`, `varsto p2p rendezvous set <url> | on | --off | status` or the Peers page changes it, `VARSTO_RENDEZVOUS=off` (or a URL) overrides it for one process, and it can be self-hosted (`varsto-rendezvous`, a static Linux binary in the daily build). The service writes its peer record there, reads the vault's records and merges them into the saved directory, observes its QUIC address there, and reaches a peer that no address answers through a coordinated punch or, last, an end-to-end encrypted relay (shown as `relayed via rendezvous`); a joining device that finds nothing on its network looks the offer up by code or link and pairs through the relay (spec 83.9). The server sees tags, IP addresses and byte counts, never vault ids, device ids, names, keys or content, and everything works without it. Pairing links and QR codes carry `rv=<token>` (and `rvu=<url>` when the offerer uses a server other than the default), so an older app version refuses a link from this one: pair an older device by typing the code.
- One Import page for every source, with the imports in progress (spec 42, *Import page and the job list*): step 1 is a choice of source as cards (a local folder or disk, a git-annex repository, a cloud drive through rclone, a torrent, YouTube), step 2 only that source's fields (YouTube: a toggle between one video and the whole channel or playlist, detected from the address, and the polite throttle under Advanced; torrents: the free-space reserve, the download directory and the storage). Every source now starts from the page and runs in the background in the service with the same engine functions as the command line. *In progress* at the top lists every unfinished import of the device (directory, annex and cloud runs, torrent and YouTube jobs, imports a command runs) with its state (waiting for space or for the policy, paused, an error with the time of the next try), files or videos done, bytes, speed and the item in hand, YouTube's videos already in the vault and failed videos with their reasons, and Pause, Resume, Remove and Try again; it follows the event `import.jobs`. API: `GET /api/import/jobs` (one uniform row per import), `POST /api/import/start`, `POST /api/import/jobs/<id>/{pause,resume,remove,retry}`, all answered without waiting for a sync. The command line has one `varsto import jobs list | status | run | pause | resume | remove` for torrent and YouTube jobs (`torrent:<hash>`, `youtube:<id>`, or a bare name); `varsto import torrent-jobs` is gone. The service steps running torrent and YouTube jobs every 20 s between syncs too. English, Finnish and Swedish.
- Torrents larger than the disk, an import source like the others: `varsto import torrent <file.torrent|magnet:> [--folder F]`, with the jobs under `varsto import jobs run | status | list | pause | resume | remove`, and `varsto import status` / `verify` covering torrent folders (Linux, spec 81, [docs/torrents.md](docs/torrents.md)): a local transmission-daemon downloads the torrent in batches that keep a free-space reserve on the download disk (`--free-min`, 15 % by default); each batch is imported into a Varsto folder with the local-directory import and a file leaves the download disk only once every block has a storage copy, one copy was read back and the folder's durability policy holds (a new folder gets "1 copy on a storage", `--min-copies N`). Jobs resume after a crash or restart and the background service steps them after each sync. `--storage cheapest` writes the new folder to the storages with the lowest price per GB-month (`varsto storage price` or the built-in price data). A torrent can go into an existing folder: files it holds at the same path with the same size are not downloaded; `--verify-existing` downloads and compares them instead (identical: not stored again; different: left in the download directory as a conflict, the folder unchanged). Lab scenario `torrent-spool`.
- YouTube channels into folders (`varsto import youtube | jobs run | jobs status | jobs pause | jobs resume | jobs remove | youtube-scan`, [docs/youtube.md](docs/youtube.md), spec 82). The local yt-dlp lists a channel, playlist or video flat, then downloads one video at a time with the polite defaults of the manual workflow (25-65 s between videos, 2 s between requests, 600 kB/s, one fragment, errors never abort; each overridable per job, plus `--format`, `--cookies-from-browser` and `--extra-arg`) into a spool directory that never takes the download disk below a reserve (15 % by default, `--free-min`): a video starts only when its expected size fits, and a download is stopped when the disk fills. Each finished video goes into the folder as `<channel>/<date> <title> [<id>].<ext>` with its `.info.json` (encrypted on the storages: `--storage NAME` or `--storage cheapest` by the known storage prices) and leaves the spool once the folder's policy holds (one copy on a storage by default). Every video is known by its YouTube id: one that any folder of the vault already holds (a job's import book, file names `[<id>]` in attached folders, `import youtube-scan` of a folder or a directory) is never downloaded, and listing again later brings only new videos. A failing video (private, removed, blocked) is recorded and tried again after 1, 4, 16 ... hours (at most a week), given up after six tries. The background service steps the jobs after every sync on desktops; `varsto status` shows them. Only for content you may keep a copy of.
- `varsto service remember` now works without a desktop session (over SSH, on servers). It tries the desktop keyring, then `systemd-creds encrypt --user` (an encrypted `passphrase.cred` in the device directory, read by the service at start, survives a restart), then the Linux kernel keyring (until the computer restarts), and says which one it used; when none works the error lists what was tried. New `varsto service forget` removes the passphrase from whichever store holds it, and `varsto service status` shows where it is remembered (spec 72).
- The unsigned iOS `.ipa` joins the release download set (`publish-ci-release.sh` adds it to `SHA256SUMS` and `manifest.json`) and gets a download card on the website.
- Mailbox for offline pool disks: `varsto mailbox` and `/api/mailbox` stage blocks from a docked disk into a durable, hash-checked outbox for a pool disk or storage that is away, so a block only on disk A reaches disk B when B is docked; staging keeps 15 % or 50 GB free on the device (configurable), staged copies never count for a policy, and the Storages page shows the lines in en, fi and sv (spec 72).

### Fixed

- Buttons no longer run off the right edge on a phone (Android WebView, 360 to 412 px): rows of adjacent buttons wrap onto more lines and long labels wrap inside their button, so no page scrolls sideways.
- Peer-to-peer: the reachability self-probe works again. It dialled the device's own certificate, which a device refuses since it may never be its own peer, so a device behind a forwarded or public port was never marked reachable unless its address was configured; the probe is now a dedicated exchange (spec 73). A request retried after a kept TCP connection dropped now carries a fresh token instead of one the peer may already have spent.
- Pull: a file edited after the scan is no longer overwritten; the remote version stays pending and is merged on the next sync instead of replacing the edit.
- Pull: one bad file (a merge error, or a conflict copy that cannot be downloaded) is recorded as unavailable and no longer stops the folder's pull or push.
- Scan: an unreadable file or directory is kept and counted in the push report, instead of aborting the folder so that files under it looked deleted.
- Disk insert tidy deletes only packs the ledger dropped; a pack the device has not seen is kept, including after a storage was skipped.
- Membership: junk objects in the folder-epoch names no longer block member removal, and epoch numbers at the limit no longer panic.
- Membership: a revoked device is no longer granted the next folder key, so a removal sticks for folders that were not re-keyed.
- Membership: a removed device's folder records, grants and escrow stop counting at the removal sequence; a later record from it is refused.
- Membership: a removed device's records count up to its cut-off for devices that joined later, so their manifests and maps are no longer refused.
- Recovered devices own folders whose owners were all removed from the vault.
- Push: a later ledger batch is pushed across a missing early batch, and the push watermark moves only along the contiguous prefix a storage holds.
- Ledger: an unsealed manifest announcement is written to disk before the manifest state is saved, so a crash no longer leaves the manifest unannounced.
- Drain and storage removal keep a pack that may be the only copy: it is copied first unless another readable copy is known.
- Rollback judge: each storage is listed on its own, so a storage that withholds or rolls back batches is flagged.
- Repair: each damaged pack is repaired over the view the previous repair left, so a second repair no longer overwrites the first one's map rows.
- One writer of a device directory at a time: operations that write local state hold `state/home.lock`, and an engine reloads state another process changed.
- Home lock: a wipe leaves no state behind.
- Attach after detach applies the whole view of every writer, so re-attaching a folder gets what it had before.
- Trash upkeep acknowledges the dead marks it reads from map records, so the owner's upkeep no longer waits a sync for them.
- Full devices may write snapshot records (members, replicas and untrusted writers are still refused).
- S3: a body of exactly the size cap is accepted, and a `Range` answer's `Content-Range` says where the body starts, so `fsck` no longer calls every pack short.
- Format 2: packs of any length are read.
- Visualization: shows a loading note, an error with retry, or an honest empty-vault note instead of the example scene before real data arrives.
- Thumbnails show in the page: the page policy allows `blob:` images.
- Daily build: the Android job receives the repository secrets; the release APK includes the AndroidX libraries; the daily signing job takes the version only from a quoted environment variable and rejects anything that is not a Varsto version.
- Daily assembly accepts the screenshots artifact with its language directories and a package that is both a build artifact and part of the download set.

### Security

- TLS handshake deadline holds while a peer trickles bytes, and an address may hold at most 64 unfinished handshakes (previously one address could hold all 256 TCP slots).
- Local API: a stalled local client can no longer freeze the API, tray or MCP; bodies and responses run on other threads and each socket times out (vendored `tiny_http` under `third_party/`).
- Rendezvous server: each rate-limit class has its own bucket map, so a spoofed UDP flood cannot refuse new TCP, put or control clients.
- Rendezvous server: a lookup answer is written out in pieces and a lookup address holds only a few tokens, so a large lookup no longer exhausts the server's memory cap.
- Membership: only an administrator's organisation epoch, revocation or wipe is adopted; a member's wipe is ignored.
- Dependencies: patched the advisories cargo audit reported (ctutils, rustls-webpki, webpki-roots, tokio, zstd).
- Workflows default to read-only `contents`; write access stays only on the jobs that publish, and checkouts that do not push drop their credentials. Branch protection and the protected daily-key environment still need turning on in the GitHub UI.

## [0.0.1-alpha.15] - 2026-10-16

Spec sections 62 to 71. Storage format 2: vaults of alpha.14 and earlier are not read and must be recreated; every device must run alpha.15. This is still an alpha: not for production data. Two findings of the security review (file lists and share epochs accepted on the folder key alone) wait for the records layer of the next format and are not closed here.

### Changed

- Format 2 blocks (spec 62): chunk nonces follow the packed bytes, chunks are
  compressed with zstd level 3 after a 64 KiB probe, the chunker's Gear table
  is keyed per folder with new block sizes by file size, and every block of
  every storage is stored in packs (64 MiB, 256 MiB on cold storages) with
  encrypted pack indexes, places in the ledger and rewriting of mostly dead
  packs. Tombstone lists are kept per folder under the folder's metadata key,
  so members of a shared folder read them, and a tombstone of another device
  never kills a block the ledger still claims. Pushes, moves, repairs,
  storage removals and Strongroom conversions collect blocks across files
  into packs; imports pack each content. Reads of packs are bounded by the
  pack target plus one block. The storage format version is now 2: vaults of
  format 1 (0.0.1-alpha.14 and earlier) are not read. Alpha.15 refuses them
  when it opens one or joins through its storage, with a message that says to
  recreate the vault (`varsto reset --yes`, `varsto init`, sync the files
  again); alpha.14 refuses a format 2 vault. Keep the alpha.14 binary to read
  an old vault.
- Windows: the portable zip is gone; install with the setup program
  (`Varsto-<version>-setup.exe`), which is now the only Windows download, also
  on the daily channel. `varsto update` and `varsto update --daily` always
  install through it; an old portable copy is told to download and run the
  installer once, and updates continue automatically after that (spec 65).
- Disk initialisation (`disk init`) uses one drive layout (spec 66): GPT only,
  one partition starting at 1 MiB, a partition type per filesystem, with
  command builders for Linux, macOS and Windows.
- Messages use real singular and plural forms instead of "(s)".
- `varsto service remember` over SSH without a desktop keyring now fails at
  once with an explanation (use `VARSTO_PASSPHRASE` or `varsto unlock`).
- Camera upload folders on phones are send-only, the encrypted default is
  explained, and such a folder cannot be turned selective.
- A folder without a placement is written to the fewest storages that keep
  its policy.
- Interface: the Finnish and Swedish translations cover the rest of the
  interface (composite lines, plurals, organization header, path labels,
  ledger batch counts); the coverage test now also checks the static page,
  sentences in the scripts and the composite patterns.

### Added

- Windows (spec 65): `varsto-window.exe` shows the interface in a native
  WebView2 window (saved size and position, one window per user, tray starts
  it, browser fallback), a single tray per session, and the Inno Setup
  installer (upgrade in place, repair, uninstall that keeps the data folder,
  WebView2 check). Windows copies installed by the setup program check for
  updates daily (`varsto config auto-update`, interface switch), install the
  signed setup program silently, and show toast notifications.
- `varsto update --daily` and `--check --daily` (spec 67): installs the newest
  daily build from `daily/latest/`, whose checksum list is signed with a
  separate daily key (`daily-key.pub`); the updater checks the signature, the
  channel, the signing time and the build age, and a daily signature never
  validates a release or the other way round. Daily builds are automated by
  `daily.yml` (all platforms when main moved, a signed rolling pre-release)
  and shown on a static daily page of the website.
- Files page: a folder overview (name, size, files, mode, last change) and a
  colour-coded safety indicator per folder, also in the navigation: 100 % in
  external storage, 100 % on your own disks only, partly protected (with the
  percentage) or only on devices. It is computed from the ledger and carried
  in `protection` of every folder in `/api/status` (spec 63). File lists have
  a compact (default) and a comfortable density, kept in the browser.
- Visualization page (spec 64): an isometric live board of devices, storages,
  the disk pool and the cloud with animated flows (bytes per second, folder,
  estimated finish), verification and repair rings, protection per folder,
  the offline disk stack with the docked disk's phase (a SATA dock sprite),
  cost estimates and alerts. Full screen (button or F) fills the display at
  its native size, including 16:9 and 4K, with real full screen in the
  browser and in the Android, macOS and Windows shells; Esc, the button and
  Back leave it. Background follows the theme or is Light or pure black.
  Flow labels keep their place and particles are calmer. New `GET /api/viz`
  snapshot; sprites from `website/tools/render/viz_sprites.py`.
- iOS: an unsigned `.ipa` for AltStore, SideStore and Sideloadly, built by
  `apps/ios/make-ipa.sh` or the manually started GitHub workflow `ios-ipa.yml`
  (also on `ios-v*` tags); app icon asset catalog, iPad orientations, version
  numbers in `Info.plist`; build, install and cost notes (GitHub, Scaleway Mac
  mini) in `docs/ios-build.md`. The Rust core is linked statically and the
  build checks the executable.
- Pairing (spec 68): the offer lists every usable local address, best first
  (private, then public, then tunnel addresses; loopback, link-local and
  container bridges skipped), and carries them all in the pairing link. Joining
  tries the typed address, the link's addresses, then a search of the local
  network from every interface, with visible progress and an error that names
  what was tried and why it failed.
- Forwarding (spec 70): a device attached to a folder, also with selective
  sync and holding no files, carries blocks other devices wrote to the
  storages it can write when the folder's copy rules still need them (checked
  by hash, written as packs, read back and claimed); leases on the storages
  keep two forwarders from writing the same blocks. New `varsto forward`,
  `/api/forward` and a forward activity kind. The attach dialog asks for full
  or selective sync and the direction; `POST /api/folder/attach` and
  `varsto folder attach` take a mode (`--mode send-only|receive-only`).
- Android and phones: photos and videos already on the phone are backed up,
  newest first, when a camera folder is added.
- Website: a French translation of every translated page and a language
  switcher; all screenshots are refreshed on every build, in English, Finnish
  and Swedish, plus a full-screen visualization shot; deploying refuses pages
  that still say no binaries are published.

### Fixed

- Draining and placement: a storage that a folder is written to cannot be
  drained, a folder cannot be placed on a drained storage, stale storage
  locations leave the view after a drain, and the Placement dialog shows the
  folder's real placement with places tied to the ticked storages.
- Storages: every device lists the vault's storages, and the same bucket,
  remote or directory cannot be added twice. Phones add S3 and rclone
  storages only (a local directory is refused by design); peers are no longer
  listed as storages.
- Thumbnails are made for storages added later, and an early, bounded thumbnail
  pass runs for existing folders before the upload.
- Overview counts, paths and device names in the interface.
- Printing the recovery package works in the interface and in the macOS
  window; clicking the macOS Dock icon keeps the window.
- Android: Back goes through the page first (it closes a dialog or returns to
  the previous view before leaving the app), and the on-screen keyboard
  shrinks the page instead of covering fields.
- Verification: blocks stored within the larger of the verification window
  and 24 hours are "verification pending" instead of a violation; copy-count
  rules are unchanged.
- Responsiveness (spec 71): read-only API routes are answered on their own
  threads and, while a sync holds the state, from the last kept answer marked
  stale; the upkeep after a sync lets go of the state between steps;
  `Engine::status` reads the ledger once (6.2 s to 0.7 s on a vault of 50 000
  files). The page asks each background read once at a time, draws the summary
  once, draws file lists 300 rows at a time without redrawing equal answers,
  and is never reloaded when the service is busy or restarts.
- `varsto reset` clears the vault marker and restarts a running service;
  `varsto update` starts a running service again after replacing the binary.
- Smaller: the musl fallback build works when `musl-gcc` is absent; two test
  races in CI.

## [0.0.1-alpha.14] - 2026-10-14

Spec sections 32 to 60. Storage format 1 unchanged; every device must run alpha.14 (the ledger view cache and the record checks changed).

### Hardening

- The STUN side channel of the peer socket is bounded and only accepts the
  answer to an open request (spec 60).
- The browser opens the interface with a one-time start code instead of the
  session token; the token is accepted in headers only; downloads and the
  viewer use per-file tickets; API answers are never cached (spec 60).
- Strongroom: a key given by hand must match the key commitment published
  with the folder (`check_hex`), and the libfido2 tools always ask for the
  PIN (`strongroom --uv` also requires user verification) (spec 17, 60).
- Device passphrases need at least 12 characters, and no secret is taken from
  the command line any more: `join --vault-key/--words`,
  `--s3-secret-access-key`, `storage add-s3 --secret-access-key`,
  `mcp --key`, the shares of `recovery combine` and `org admin --root-words`
  are replaced by prompts, files, environment variables and standard input;
  the macOS keychain gets the passphrase on standard input (spec 28, 60).
- Updater: the manifest must be signed (`manifest.json.minisig`), a signed
  list older than the last accepted one is refused, the GitHub cross-check is
  required unless `update --allow-single-source` is given, and a version not
  newer than the running binary is never installed (spec 60).
- Reads from storages are bounded (a chunk at most 16 MiB and 64 bytes, a
  record 256 MiB, S3 and rclone refuse longer answers before reading them),
  pack indexes are validated, and a panic while checking one object ends only
  that object (spec 60).
- restic repository logins (`rest:https://user:password@host`) are cut from
  logs, status and the kit note, the password command shows its first word
  only, and a support bundle carries a redacted `config.json` (spec 60).
- MCP: a key's last use is kept apart from the keys, so a use cannot undo a
  revocation; `varsto mcp` needs a key while the service runs; a scoped key
  sees only its folders in `/api/status` (spec 60).
- Names of devices and people cannot hold control, zero-width or direction
  characters (checked when made and when read from a code), and the command
  line shows names escaped (spec 60).
- Disk pool markers carry a MAC under the vault's key: a disk that only
  repeats the public fields is not adopted and gets no writes until
  `varsto disk add` takes it in (spec 60).
- Peer transport: a router mapping is published only after our own probe
  reached us, TCP request heads have a 5 second deadline and an address may
  hold at most 8 unfinished ones, QUIC has limits on incoming connections
  and streams (spec 60).
- Temporary files beside a folder's files are created exclusively under a
  random name with mode 0600, and manifests, trash records and notes cannot
  name Varsto's own files (`.varsto*`, `.varsto-placeholder`, `.varsto-link`).
- A malformed `%` escape in a request no longer kills the API worker thread.

### Added

- Windows installer (`Varsto-<version>-setup.exe`, Inno Setup, spec 63):
  per-user in `%LOCALAPPDATA%\Programs\Varsto` without administrator rights
  (or for all users with elevation), Start menu and desktop shortcuts with the
  Varsto icon, the background service and tray at login, an uninstaller that
  keeps the data folder unless asked, and a check for the Microsoft Edge
  WebView2 Runtime. Running the installer again upgrades or repairs the
  installation in place: it closes the window, tray and service, replaces the
  files and starts Varsto again; a downgrade needs a confirmation (and is
  refused when silent). The portable zip stays, now with the window program.
  [docs/windows.md](docs/windows.md).
- Varsto's own window on Windows (`varsto-window.exe`, WebView2 through `wry`
  and `tao`): the local interface in a native window with the Varsto icon, one
  window per user (a second launch focuses it), size and position remembered,
  closing it leaves the service and tray running, and the tray's "Open Varsto"
  opens it. Without WebView2 the interface opens in the default browser and a
  message says how to install the runtime. Linux and macOS are unchanged.
- Automatic updates: the service looks for a new version once a day and, on
  Windows, installs it by itself (the installed copy downloads the signed
  `Varsto-<version>-setup.exe`, checks it like every archive and runs it
  silently from a private folder); elsewhere it shows a notification. Switch
  it off in the interface (Settings, Service) or with
  `varsto config auto-update off`. New command `varsto config`.
- Windows notifications from the service (toast), for example "update
  available".
- Tray: one tray per device directory and Windows session.

- Live activity between devices (spec 32).
- Bit-rot check (scrub) with restores from good copies (spec 33).
- Whole drives for disk pools: init, insert, unmount, verified writes (spec 34).
- Backups with restic: a plaintext mirror on one device, backed up into a
  restic repository outside the vault's storages (spec 35).
- File analyses (spec 36) and MCP keys (spec 37).
- Losing ledger copies and rebuilding them (spec 38).
- Media-aware parallel verification and hardware-decoded thumbnails (spec 39).
- Disk bookkeeping and the next disk to dock (spec 40).
- Recovery package guide and the progress bar at the top (spec 41).
- Importing git-annex repositories, cloud drives and local directories
  (spec 42).
- Trash: deleted files kept vault-wide (spec 43).
- Storage quotas and draining a storage (spec 44).
- Local debug logs, on by default, with secret scrubbing (spec 45).
- Original names and local name mapping (spec 46).
- Folder safety: the folder marker, the mass-deletion guard, send-only and
  receive-only folders (spec 47).
- Ignore rules (spec 48).
- File metadata: permissions, symbolic links, extended attributes, ownership
  (spec 49).
- Version history of files (spec 50) and the change history `varsto changes`
  (spec 57).
- QR invitations and `varsto://` links (spec 51).
- Router port mapping for peer-to-peer: PCP, NAT-PMP, UPnP IGD (spec 52).
- Minimum free disk space: writes pause before a disk runs full (spec 53).
- Event stream for the interface, `GET /api/events` (spec 54).
- Read-only members of shared folders (spec 55).
- Organizations: which device platforms may belong (spec 56).
- Help page in the interface, in English, Finnish and Swedish.
- CI quality gates: `cargo fmt --check`, `cargo clippy -D warnings`,
  `cargo audit` and `cargo deny check` (`deny.toml`).
- Website: comparison pages for Cryptomator, rclone and restic/borg.
- Recovery kit: a "Key check" line and `varsto recovery combine --check`,
  which refuses a key rebuilt from a share of another kit; two shares with
  the same index are refused.
- `storage add-s3 --insecure-http` (`join --s3-insecure-http`): an `http://`
  endpoint outside this computer is refused without it.
- Staged moves to disk pools: `varsto move <folder> --from <storage> --to <pool>` records a
  resumable job that moves what fits on the attached disks, waits for the next
  disk and goes on by itself; `--path`, `--keep-source`, `move status|pause|resume|cancel`,
  disk groups, `disk suggest` and the `move.waiting` and `move.done` events (spec 59).

### Changed

- Hardening: key files and the device directory are created with private
  modes from the first byte; session tokens and MCP key digests are compared
  in constant time; key strings are wiped on drop and never shown in Debug
  output; the Strongroom key wrap binds the vault id; the software security
  key is built only with the `software-key` feature; a replica skips junk
  names under `chunks/`; Shamir shares come from `blahaj` instead of `sharks`
  (RUSTSEC-2024-0398), with the same share encoding.

- The design documents mark what is built and what is not; the top-level
  documents separate released features from unreleased ones.
- Faster syncs: the Lamport clock is kept in memory and reserved in
  `clock.json` in blocks of 1000 values (spec 6); storages are opened once
  per sync, S3 conditional writes are probed once and skip the HEAD before
  PUT, uploads go to several storages side by side (spec 12); a sync scans
  each folder once; release builds use thin LTO and mimalloc.

### Security

- Ledger authorization and gap handling (spec 58): replicas and members of
  shared folders count only for their own claims and folder, checkpoints
  speak only for their signer, a withheld batch holds back the ones after it
  and is reported, junk under a device's ledger name no longer fences it
  (`varsto ledger clean-junk`), and revocations follow the order of the key
  epochs (`varsto device resolve-epoch` when two share a number).

## [0.0.1-alpha.13] - 2026-10-13

### Added

- Backups (spec 31): pick a folder on any device and Varsto keeps encrypted,
  read-only snapshots of it on external storages only, never on devices, for
  a number of days (90 by default), then deletes the expired ones. Daily,
  weekly or manual snapshots; restores into a directory you name, from the
  interface (`Backups` page) or `varsto backup …`.
- Lab scenario for backups.

### Changed

- Older versions do not understand backups: every device of a vault must be
  on alpha.13 before a backup is added.

## [0.0.1-alpha.12] - 2026-10-12

### Added

- Packs for small blocks (spec 30): blocks up to 128 KiB travel together in
  packs of about 4 MiB, one storage object per pack, read with ranged
  requests. Used on S3 buckets, rclone remotes and directories; cold storage,
  disk pools and transferrer disks keep single objects.
- The interface, tray, menu bar, mobile shells and the website in Finnish and
  Swedish; English stays the default.
- Website: Contribute page, sitemap, canonical and social tags.

### Fixed

- S3: a ranged read answered with status 200 and just the range is accepted.
- Packs: a read that misses reloads the pack indexes; deletions by another
  device are seen before a write is skipped.
- Storages without packs write each block on its own, so a full or missing
  disk is reported as such.
- S3: a clock behind is corrected as well as one ahead (servers answering
  400 as well as 403).

### Changed

- No compatibility with alpha.11 and earlier: a device on an older version
  does not see blocks in packs.

## [0.0.1-alpha.11] - 2026-10-12

### Added

- Background by default: service, peer-to-peer, updates and thumbnails
  (spec 29); block sizes chosen by file size; a default durability policy.
- New files go peer to peer during their upload.
- Command line beside the background service: folders, unlocking, clock.
- Website: comparison pages (Syncthing, Resilio Sync, MEGA, Filen, Tresorit,
  git-annex).

### Fixed

- `varsto update` never says "up to date" while a newer version exists.

## [0.0.1-alpha.10] - 2026-10-12

Includes the work labelled 0.0.1-alpha.9 in the spec and the blog, which was
never tagged on its own.

### Added

- Data placement: per-folder placement, moving data between storages, disk
  groups (spec 23).
- Shared folders: confirming the requester by fingerprint, removing members
  with share epochs, Strongroom re-key (spec 24).
- Manifest listing and pruning (spec 25); automatic repair (spec 26).
- Signed releases: `SHA256SUMS` signed with an offline release key; the
  updater refuses an unsigned release and compares with the GitHub release
  as a second channel; `varsto verify-release`.
- File-manager integration on Linux (Nautilus, Dolphin, Nemo) and Windows
  (Explorer).
- Organizations: administrators, approvals, removing a person (spec 27).
- Hardening against other devices, storages and peers (spec 28), after a
  security review of alpha.10.
- Test lab: a small internet in virtual machines with end-to-end scenarios;
  a scale scenario (20 000 small files and 1 GiB).
- Website: benchmarks (Paris, Amsterdam, Warsaw; a home behind NAT), the
  forum, the move to varsto.net.
- CI: every platform built, tested and photographed on GitHub-hosted runners.

### Changed

- Peer-to-peer downloads keep up to eight blocks in flight, fetch small files
  ahead and share one connection per peer; serving blocks no longer starts a
  full sync; QUIC and TCP are tried in the order that measured faster.
- Push writes objects from eight uploader threads; one zstd context per
  thread.
- Moving data writes a ledger entry that alpha.8 and earlier cannot read:
  update every device first. From this version on, unknown entries are
  skipped.

### Fixed

- S3: response bodies up to 2 GiB (large ledger batches and file lists);
  sync from a device whose clock is off.
- Linux keyring: never wait forever for `secret-tool`; the install always
  restarts the service unit.
- Thumbnails: decode limits and an ffmpeg timeout.

## [0.0.1-alpha.8] - 2026-10-09

### Added

- Automatic verification, storage prices and placement suggestions (spec 20).
- Removing a device: revocation, key epochs and remote wipe (spec 21).
- Ledger upkeep: signed checkpoints, acknowledgements and pruning; one batch
  per action; a cached view so a sync applies only new batches (spec 22).
- Folders kept encrypted on a phone hold encrypted blocks, never plaintext;
  in-app viewer and camera upload on Android.
- "Where your data is" map, live peer-to-peer traffic view, download progress.
- Strongroom: backup security keys and converting existing folders.
- Remove a storage safely; detach or remove folders; unique top-level names;
  transferrer disks with a destination device.
- Linux: installs itself at the first start; background sync for
  command-line users.
- MCP: the assistant can never delete or replace files.

## [0.0.1-alpha.7] - 2026-10-09

### Added

- Pair a device with a one-time code from the interface or the command line
  (SPAKE2; `varsto pair offer` and `varsto pair join`).
- macOS: Finder actions for placeholders (download, free up space,
  double-click to open); the app installs from a disk image.
- Peer-to-peer through NAT: STUN, QUIC with pinned certificates, relay
  through one of your own reachable devices (spec 15, NAT traversal).
- Disk pool: a storage made of removable disks (spec 19).
- Phones: add files and subfolders, open a file in another app, a per-folder
  mode for plain files in internal storage.
- Durability policies edited in one table; file details name the storages;
  joining accepts the 24 recovery words.

## [0.0.1-alpha.6] - 2026-10-08

### Added

- The source is public on GitHub under the PolyForm Shield License 1.0.0;
  history rewritten before publication.
- macOS and iOS apps built on GitHub Actions; Linux, Windows and Android on
  throw-away cloud machines; cross-platform integration test through S3.
- Native macOS app with its own window, menu-bar item and the command line in
  the bundle (Apple Silicon).
- Files-first interface: folder tree, Files view with state squares and a
  details pane, phone mode, light and dark themes, device reset, placement
  suggestions from open price data.
- New logo and app icons; illustrations rendered in Blender.

## [0.0.1-alpha.5] - 2026-10-08

### Added

- Recovery kit: the vault key as 24 words with 2-of-3 shares (spec 18).

## [0.0.1-alpha.4] - 2026-10-08

Includes the work labelled 0.0.1-alpha.3 in the spec, which was never tagged
on its own.

### Added

- Post-quantum hybrid cryptography: ML-KEM for sharing keys, Ed25519 +
  ML-DSA-65 signatures; sealed share tokens (spec 11).
- Remote storages: S3-compatible buckets and rclone remotes (spec 12).
- Last-accessed times and the MCP server with per-folder grants and cost
  advice (spec 13).
- Durability policies with alerts (spec 14).
- Peer-to-peer block transfer (spec 15) and compression before encryption
  (spec 16, format version 1).
- Strongroom folders opened with a FIDO2 security key (spec 17).

## [0.0.1-alpha.2] - 2026-10-08

### Added

- Background service, tray and menu-bar apps; self-update (spec 10).
- Selective sync and placeholders; transferrer disks; untrusted replicas;
  shared folders; encrypted thumbnails; mobile shells; folders kept encrypted
  on a device (block cache).
- Website: Features, Use cases and Screenshots pages.

## [0.0.1-alpha.1] - 2026-10-08

### Added

- The local desktop interface and macOS app bundle packaging.

## [0.0.1-alpha.0] - 2026-10-08

The first vertical slice: a command-line tool with a small local interface,
one storage backend (a directory), and the smallest set of mechanisms that
make the core idea real (spec 1 to 9).

### Added

- Content-defined chunking and deterministic chunk encryption keyed by the
  chunk's own keyed hash, so equal content deduplicates without coordination.
- Chunks, folder manifests and ledger batches written to a local-directory
  storage with put-if-absent semantics.
- Manifest merging with version vectors: concurrent edits keep both versions
  as a conflict copy, a deletion never beats a concurrent edit, deleted files
  go to a local trash.
- A device restored from an old backup is detected and refused as a signer.
- `fsck --verify` re-hashes every referenced object and reports claims the
  storage cannot back.

[Unreleased]: https://github.com/janttsu/varsto/compare/v0.0.1-alpha.18...HEAD
[0.0.1-alpha.18]: https://github.com/janttsu/varsto/compare/v0.0.1-alpha.17...v0.0.1-alpha.18
[0.0.1-alpha.17]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.17
[0.0.1-alpha.16]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.16
[0.0.1-alpha.15]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.15
[0.0.1-alpha.14]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.14
[0.0.1-alpha.13]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.13
[0.0.1-alpha.12]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.12
[0.0.1-alpha.11]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.11
[0.0.1-alpha.10]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.10
[0.0.1-alpha.8]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.8
[0.0.1-alpha.7]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.7
[0.0.1-alpha.6]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.6
[0.0.1-alpha.5]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.5
[0.0.1-alpha.4]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.4
[0.0.1-alpha.2]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.2
[0.0.1-alpha.1]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.1
[0.0.1-alpha.0]: https://github.com/janttsu/varsto/releases/tag/v0.0.1-alpha.0
