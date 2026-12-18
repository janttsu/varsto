# Releasing Varsto

How a release is built, signed and published, and how clients check it.

## Signed releases

Every release publishes, next to the archives on the download page:

- `SHA256SUMS`: the SHA-256 of every file of the release;
- `SHA256SUMS.sig`: a detached signature of `SHA256SUMS` made with the Varsto
  release key;
- `SHA256SUMS.slh`: the second, hash-based signature of `SHA256SUMS`
  (SLH-DSA-SHAKE-256s, FIPS 205; see "Two signatures" below);
- `manifest.json`, `manifest.json.minisig` and `manifest.json.slh`: version
  and per-file notes for the download table, and its two detached signatures
  (same keys and formats; the trusted comment is
  `timestamp:<unix time> file:manifest.json version:<version>`).
  `scripts/sign-release.sh` signs both, so sign after the manifest is final.

The signature is in [minisign](https://jedisct1.github.io/minisign/) format:
Ed25519 over the BLAKE2b-512 hash of `SHA256SUMS` (the "ED" prehashed
algorithm), plus a signed trusted comment
`timestamp:<unix time> file:SHA256SUMS version:<version>`.

The **public key** is in [`release-key.pub`](release-key.pub), built into every
`varsto` binary (`crates/varsto-cli/src/update.rs`) and shown on the download
page:

```
untrusted comment: minisign public key 2861CE1D220B07F3
RWTzBwsiHc5hKJfkPOF6AQQWdIOHE1jf/UMs/GUCoOqocAJftz915FBF
```

The **private key** is the maintainer's release key. **During the alpha it is
not kept offline**: the Ed25519 and SLH-DSA release keys, the separate daily
keys and the Android keystore are held by the maintainer's tooling on the
online build machine, and releases are signed there with
`scripts/sign-release.sh` or `website/publish-ci-release.sh`. They are never
in this repository, in CI or on the web server, but there is no offline
ceremony yet. The alpha release keys are therefore a lower-assurance trust
root: a valid signature shows that a build came from the maintainer's
tooling, not that it was signed on a machine that never touches a network. The
offline key ceremony starts with the beta
([docs/release-key-ceremony.md](docs/release-key-ceremony.md)): new release
keys are made on an offline Raspberry Pi and releases are signed there.

The Ed25519 key is an OpenSSL Ed25519 PEM
file plus its 8-byte key id in hex (same name, extension `.id`), handed to the
signing script with `VARSTO_RELEASE_KEY=/path/to/release-key.pem`. Signing
needs OpenSSL 3 (on macOS: `brew install openssl@3`; LibreSSL cannot do raw
Ed25519).

### Two signatures: Ed25519 and SLH-DSA-SHAKE-256s

Every signed file carries **two** signatures and the updater installs nothing
unless **both** verify against public keys pinned in the binary:

1. the minisign Ed25519 signature above (`.sig` / `.minisig`);
2. an SLH-DSA-SHAKE-256s signature (`.slh`, FIPS 205, a hash-based scheme that
   does not depend on elliptic curves or lattices). It signs the trusted
   comment of the Ed25519 signature, a newline, and the file bytes, with the
   FIPS 205 context string `varsto-release-v1` (`varsto-daily-v1` for the
   daily and fast channels), so an old genuine signature cannot be paired
   with a fresh comment and a release signature is never valid for the daily
   channel. The signature is about 30 KB (text file, base64); verifying it
   takes well under a second.

The SLH-DSA public keys are [`release-key-slh.pub`](release-key-slh.pub) and
[`daily-key-slh.pub`](daily-key-slh.pub), built into the binary like the
Ed25519 ones and published beside them on the site. They are different keys:
the release one never verifies a daily list and the other way round.

The implementation is the RustCrypto `slh-dsa` crate (pure Rust, no native
code, so it builds for Android, iOS and Windows like the rest). It has **not
been independently audited**; that is the reason Ed25519 stays (both must be
forged) and it is said here rather than hidden.

The files hold the real public keys: release key id `89e67bc070620913`,
daily key id `83b1f2c227b0fe8f` (the id is in each file's untrusted comment).
The private keys exist only on the owner's machines (online during the alpha).

#### Making the SLH-DSA keys (once per kind, owner; again only to replace a key)

On the machine that holds the Ed25519 keys (the build machine during the
alpha, the offline Raspberry Pi from the beta):

```
cargo build --release --locked --manifest-path tools/varsto-slh/Cargo.toml
S=tools/varsto-slh/target/release/varsto-slh
$S keygen --kind release --secret-out ~/.config/varsto-release/release-slh.key --public-out release-key-slh.pub.new
$S keygen --kind daily   --secret-out ~/.config/varsto-release/daily-slh.key   --public-out daily-key-slh.pub.new
mv release-key-slh.pub.new release-key-slh.pub; mv daily-key-slh.pub.new daily-key-slh.pub
```

`keygen` writes the secret key with mode 600, refuses to put it inside a git
work tree and never overwrites a file. Back the secret files up like the
Ed25519 keys; they never go into the repository, CI logs or the web server.
Commit only the two `*-key-slh.pub` files, and also copy `daily-key-slh.pub`
into `DAILY_SLH_PUBLIC_KEY` in `ops/site/daily-sync.py` (a test checks they
agree). `varsto-slh public --kind release --secret <file>` re-prints the
public key file for a secret.

Then, for CI (daily and fast channels): add the content of `daily-slh.key` as
the secret `VARSTO_DAILY_SLH_KEY` of the `daily` environment (next to
`VARSTO_DAILY_KEY`). Without it the publish step fails with a clear message
and nothing unsigned is published; builds and tests that do not sign
(`ci.yml`, pull requests) are unaffected.

Signing by hand: `VARSTO_RELEASE_KEY=<ed25519 pem> VARSTO_RELEASE_SLH_KEY=<release-slh.key> scripts/sign-release.sh`
(or `website/publish-ci-release.sh`, which calls it); the script builds
`tools/varsto-slh` itself unless `VARSTO_SLH` points at a built binary, and
refuses a key that does not match the pinned `*.pub` file. `--verify` checks
both signatures.

### What `varsto update` checks

1. `manifest.json` names the latest version and the archive for this platform
   (`varsto-<version>-<target>.tar.gz`; for Windows, always
   `Varsto-<version>-setup.exe`, which is run silently after step 5 and
   restarts Varsto itself, and a Windows copy that the setup program did not
   install is told to run the installer once; the macOS app takes the disk
   image). `manifest.json.minisig` AND `manifest.json.slh`
   must verify against the built-in public keys (the SLH-DSA one over the
   Ed25519 trusted comment and the file) and name that same version;
   an unsigned, half-signed or differently signed manifest is refused, so the
   download site cannot name an older release.
2. `SHA256SUMS.sig` AND `SHA256SUMS.slh` must verify against the built-in
   public keys, and the trusted comment must name that same version (an old
   signed list cannot be replayed for a newer version). No signature, either
   one missing or bad, or another key: the update is refused. Its signing time must not be older than that of the
   last list accepted (`update-state.json` in the device directory), and
   the version must be newer than the running binary (the version compiled in
   as `MIN_ACCEPTED_VERSION`). A list more than 90 days old is accepted with a
   warning when it is the newest on offer.
3. The archive must be listed in the signed `SHA256SUMS`.
4. Second channel: `https://github.com/janttsu/varsto/releases/download/v<version>/SHA256SUMS`
   is fetched. If it can be fetched, it must list the archive with the same
   checksum, otherwise the update is refused. If GitHub cannot be reached (or
   the release has no `SHA256SUMS` yet), the update waits and the message says
   why; `varsto update --allow-single-source` goes on with the signature alone.
5. The downloaded archive must have the signed SHA-256. Only then is the
   binary replaced.

Users check a download by hand with `varsto verify-release <file>` (it uses
`SHA256SUMS`, `SHA256SUMS.sig` and `SHA256SUMS.slh` next to the file, or
fetches them; add `--github` to compare with the GitHub release too; `--sig`
and `--slh-sig` name the signature files), which checks both signatures, or
with minisign (Ed25519 half only; the SLH-DSA half needs `varsto` or
`tools/varsto-slh verify`):

```
minisign -Vm SHA256SUMS -x SHA256SUMS.sig -P RWTzBwsiHc5hKJfkPOF6AQQWdIOHE1jf/UMs/GUCoOqocAJftz915FBF
sha256sum -c --ignore-missing SHA256SUMS
```

Clients up to 0.0.1-alpha.8 check only the checksum; from the first release
with this code on, every published `SHA256SUMS` must be signed or those
clients refuse to update.

## Download site

The update base URL is one constant, `DEFAULT_SITE` in
`crates/varsto-cli/src/update.rs`: `https://varsto.net` (downloads under
`/downloads/`). `VARSTO_UPDATE_URL` overrides it (a mirror or a test server;
the signature check is the same). `https://varsto.net` serves `/downloads/`; the old host redirects there.

Tags `v0.0.1-alpha.3` and `v0.0.1-alpha.9` do not exist: those releases were
folded into the next tag. Do not create them afterwards.

## Steps

Every package is built and tested on GitHub-hosted runners
(`.github/workflows/ci.yml`): Linux (musl) and the cross-compiled Windows programs
on Ubuntu, those programs smoke-tested on Windows Server 2025, the Windows
installer (the only Windows download) (Inno Setup, `installer/windows`) built there and smoke-tested
(install, upgrade in place, repair, uninstall), the Android
APK in the emulator, the macOS disk image and the iOS shell on Apple
Silicon. CI never holds the release key.

1. Update `CHANGELOG.md`: rename `## Unreleased` to `## [<version>] - <date>`,
   add its link at the bottom, start a new empty `## Unreleased` above it,
   and write the blog post under `website/src/posts/` from the same list.
2. Bump `version` in `Cargo.toml`, commit, tag `v<version>`, push the tag.
   CI builds every platform, assembles the download set
   (`website/assemble-release.sh`: manifest, source archive, an unsigned
   `SHA256SUMS`) and attaches it to a draft GitHub release.
3. When the run is green, where the release keys are:
   `VARSTO_RELEASE_KEY=/path/to/release-key.pem VARSTO_RELEASE_SLH_KEY=/path/to/release-slh.key website/publish-ci-release.sh v<version> --publish`
   It downloads the run's download set, checks every file against
   `SHA256SUMS`, signs it (both signatures), uploads `SHA256SUMS`,
   `SHA256SUMS.sig` and `SHA256SUMS.slh` to the GitHub release (the second channel) and publishes it, puts the run's
   screenshots on the website and deploys the site.
   The unsigned iOS `.ipa` is built by its own workflow (`ios-ipa.yml`, a
   macOS runner) and is not in the CI download set: the script uses the
   workflow run on the tag, starts one with `release_tag` set to the tag when
   there is none and waits for it, then adds the `.ipa` to `SHA256SUMS` and
   `manifest.json` before signing. It stops with an error if the `.ipa` is
   missing.
4. `website/deploy.sh` refuses to publish a `SHA256SUMS` whose signature does
   not verify against `release-key.pub` (`scripts/sign-release.sh --verify`).

Building by hand still works: `website/build-release.sh` (Linux, Windows,
source; the cross-compiled macOS command line when cargo-zigbuild is
installed) and `website/publish-macos.sh` for a Mac-built disk image. To add
files by other means, run `scripts/sign-release.sh` last: it refuses to sign
when a listed file is missing or differs, and notes files that are not listed.

## Screenshots

Every build refreshes all website pictures, for every platform and language,
with no manual step. CI photographs (`scripts/screenshots`: an invented demo
vault; the interface in Chromium once per language, English, Finnish, Swedish,
German, Spanish and Russian (`ui-shots.py --lang`); the full-screen visualization TV scene in 4K, exported
at 1920 px as `viz-tv.png` (`viz-shots.py`, `website/tools/screenshots/viz_tv_scene.py`);
the Linux and Windows desktops, the Android emulator, the macOS window, the iOS
Simulator) and the `screenshots` job packs everything (`finalize.py --pack`,
artifact `screenshots`) as `en/`, `fi/`, `sv/`, `da/`, `de/`, `es/`, `ru/`, `viz/` and `shots.json`
(sizes per set, version, commit, date, run). Pushes to `main` and tags publish
the tarball on the rolling pre-release `screenshots-latest`; the web server
pulls it every 15 minutes (`ops/site/screenshots-sync.py`), writes `en/` to
`assets/img/screenshots/`, and `fi/` `sv/` `da/` `de/` `es/` `ru/` to `screenshots-fi/`
and the matching directories, `viz-tv.png` to `assets/img/`, and patches width, height,
cache hash and caption into the Screenshots pages (French keeps the English pictures).
The server's timer and command are unchanged; a flat tarball
from an older build is still read as the English set. The fixture dry run
`python3 -I ops/site/tests/test_screenshots_sync.py` checks the parsing and
patching (CI runs it). A set missing from a run (for example the visualization
render failed, which does not fail the build) keeps the website's previous
picture. `scripts/screenshots/update-site.sh [run id | --dir DIR]` copies a
run's (or a local test's) pictures into the repository's copy of the site.

## Daily builds: signing and publishing

The daily channel (<https://varsto.net/daily/>) carries development builds of
the main line under stable file names (`daily/latest/varsto-daily-*`) and dated
copies (`daily/builds/<id>/`). `varsto update --daily` installs from it. It has
its **own key**, separate from the release key: a signature made with the
daily key is never accepted for a release, and a release signature is never
accepted for the daily channel (different key and key id; the daily
verifier also requires `channel:daily` in the signed comment).

The **public keys** are [`daily-key.pub`](daily-key.pub) (Ed25519) and
[`daily-key-slh.pub`](daily-key-slh.pub) (SLH-DSA-SHAKE-256s, see "Two
signatures"); both are built into every `varsto` binary next to the release
keys and published at `https://varsto.net/daily-key.pub` and
`https://varsto.net/daily-key-slh.pub`. The daily list needs both signatures.
The **private SLH-DSA key** (`VARSTO_DAILY_SLH_KEY`, a file made by
`varsto-slh keygen --kind daily`) is kept like the other. The **private key** is an OpenSSL Ed25519
PEM with its 8-byte key id in hex (`daily-key.pem`, `daily-key.id`), by default
in `~/.config/varsto-release/` (`VARSTO_DAILY_KEY` overrides), mode 600, never
in this repository, in CI or on the web server. Create one with
`openssl genpkey -algorithm ed25519 -out daily-key.pem` and 8 random bytes in
hex for the `.id`; `scripts/sign-daily.sh --public-key` prints the public key
file. Replacing the key means shipping a binary with the new `daily-key.pub`;
daily installs then need a new build installed by hand once.

What is signed: `daily/latest/SHA256SUMS`, the list with the stable names, in
the same minisign-compatible format as releases, signature file
`daily/latest/SHA256SUMS.sig`, plus the SLH-DSA signature
`daily/latest/SHA256SUMS.slh` over that comment and the list. The trusted comment is
`timestamp:<unix time> file:SHA256SUMS channel:daily build:<build id>`
(tab separated; the build id is `YYYYMMDD-<commit>` as in `daily/latest.json`).
`daily/latest.json` and the page are not signed and the updater does not read
them.

Publishing a build (where the daily key is):

1. Prepare the build with `website/tools/daily/make_daily.py` and upload it
   with the rsync command in its header (never `--delete`, never touching
   `downloads/` or `testbuilds/`). It rewrites `daily/latest/`, so the old
   signature is gone from the server until the next step; updaters refuse the
   unsigned list in between.
2. Fetch the list that is now live, sign it and put only the signature next to it:

   ```
   curl -fsS https://varsto.net/daily/latest/SHA256SUMS -o SHA256SUMS
   VARSTO_DAILY_SLH_KEY=<daily-slh.key> scripts/sign-daily.sh --build-id 20261016-316c579 SHA256SUMS
   rsync SHA256SUMS.sig SHA256SUMS.slh <host>:<web root>/daily/latest/
   ```

   The script refuses a list that names anything but `varsto-daily-*` files
   with SHA-256 sums, checks that the key matches `daily-key.pub` and verifies
   its own signature. `--verify` re-checks a signature file.
3. `varsto update --check --daily` on any machine shows the new build.

What `varsto update --daily` checks: both signatures of the list against the
daily keys; `channel:daily`, `file:SHA256SUMS` and a valid build id in the signed
comment; a signing time not older than the last daily list accepted
(`update-state-daily.json`, separate from `update-state.json`), not more than
a day ahead of the clock and not more than 30 days old; a build not older
than the installed daily build (`update-channel.json`, written after a daily
install; compared by the date in the build id, and by signing time within one
day); and the SHA-256 of the download against the signed list. Daily builds
have no second channel (no GitHub copy). The macOS disk image and the Android
and iOS packages are not installed by the command line. A build installed this
way shows as `daily build <id>` in `varsto --version` and `varsto status`; the
background updater stays on releases and never installs a daily build.

## Android in-app updates

The Android app updates itself (`crates/varsto-cli/src/apk_update.rs`,
`apps/android/.../AppUpdater.kt`; user text: [docs/android-updates.md](docs/android-updates.md)).
The user picks the channel in Settings, Updates: **Release** or **Daily**.

- **Release** reads the signed manifest and `SHA256SUMS` of the newest release
  exactly as the desktop does (release key, signing time never backwards, the
  GitHub copy must agree; no single-source fallback) and takes
  `varsto-<version>-android.apk` (or the legacy `varsto-<version>-android-debug.apk`
  of the same bytes). Only a version newer than the installed one is offered.
- **Daily** takes the newer (build date, then signing time) of two lists signed
  with the **daily key**: the daily list (`daily/latest/`, `varsto-daily-android-debug.apk`,
  trusted comment `channel:daily`) and the fast list (the rolling `fast` pre-release,
  `varsto-fast-android-arm64.apk`, `channel:fast`, arm64 phones only; it may not
  exist yet). The daily APK keeps its old name but is the release build, signed
  with the same Android keystore as releases, so it installs over a release and the
  other way round (the version code is the limit: Android refuses a lower one). Each list has
  its own freeze state (`update-state-android-daily.json`, `update-state-android-fast.json`);
  a list signed before the last one seen of its kind, in the future or over 30 days old is refused,
  and so is a list for the other channel.
- The service downloads to `exports/updates/`, compares the SHA-256 with the signed
  list and reports it at `GET /api/update/status` (`channel`, `available`, `downloaded`,
  `verified`, `path`, `sha256`, `busy`). It never installs. The app re-checks package name,
  version code, signing certificate and the SHA-256 (while copying into the install session)
  before the system installer sees the file. Checks: every six hours (Release) or half hour
  (Daily), on app resume (at most every five minutes) and **Check now**; one small signed list
  per source. The big download waits for an unmetered network unless the user taps.
- The installed build is known by the SHA-256 of the installed APK (`VARSTO_APK_PATH`)
  matching a package the service fetched; otherwise the installed build is unknown
  and any newer list is offered (Android still refuses a lower version code).
- Nothing in the release process changes: keep `varsto-daily-android-debug.apk` as the
  stable daily name, and publish `varsto-<version>-android.apk` in the manifest.

## Fast Android channel

After every push to `main` that touches the app (`crates/`, `apps/android/`,
`ui/`, `Cargo.*`), the workflow `android-fast.yml` builds a signed **arm64**
APK (no x86_64, no emulator, no screenshots; about 10 to 25 minutes, less with
warm caches) and publishes it as the assets of one rolling pre-release with
the tag `fast`, recreated on every run:

- <https://github.com/janttsu/varsto/releases/download/fast/varsto-fast-android-arm64.apk>
- `latest.json` (channel, build id `YYYYMMDD-<commit>`, commit, version, SHA-256, CI run)
- `SHA256SUMS`, `SHA256SUMS.sig` and `SHA256SUMS.slh`

The APK is signed with the same release keystore secrets as the Android job
of `ci.yml`, so it installs over (and is updated by) a normal Varsto. Its
version code is that of the workspace version, the same as the next daily or
release: a fast build does not replace a newer release.

The list is signed with the **daily keys** (secrets `VARSTO_DAILY_KEY` and
`VARSTO_DAILY_SLH_KEY` of the `daily` environment, which allows `main` only; the publish job names that
environment). Format as for the daily list, with `channel:fast` in the signed
trusted comment and `varsto-fast-*` names:
`timestamp:<unix time> file:SHA256SUMS channel:fast build:<build id>`. A fast
list is not accepted as a daily one (`varsto update --daily` requires
`channel:daily`, and `scripts/sign-daily.sh --verify` checks the channel it is
given), and a daily list is not accepted as a fast one. Nothing in the app
reads the channel; check a download by hand:

```
scripts/sign-daily.sh --verify --channel fast SHA256SUMS
sha256sum -c SHA256SUMS
```

Runs: one build at a time (group `android-fast`, newest `main` wins, an older
build is cancelled); publishing is never cancelled and drops a build that is
no longer the tip of `main`. A manual run (`workflow_dispatch`, optional
`ref`) builds anything but publishes only the tip of `main`. Gradle downloads
are retried (three attempts). One-time setup: the Android signing secrets
(`VARSTO_ANDROID_KEYSTORE`, `VARSTO_ANDROID_KEYSTORE_PASSWORD`,
`VARSTO_ANDROID_KEY_ALIAS`, `VARSTO_ANDROID_KEY_PASSWORD`) and the `daily`
environment with `VARSTO_DAILY_KEY` and `VARSTO_DAILY_SLH_KEY` must exist; the first run after merging
creates the `fast` pre-release.

## Rotating or losing the key

The updater pins exactly one release key pair (Ed25519 and SLH-DSA), compiled
into the binary from `release-key.pub` and `release-key-slh.pub`
(`crates/varsto-cli/src/update.rs`). It has no list of keys, no
"next key" and no code that reads a new key from a manifest or signature
file, so a key can change only by shipping a **new binary** that has the new
public keys compiled in. That works as a two-step: one transitional release
whose archives are signed with the **old** keys (both signatures) and whose
binary carries the **new** public keys; once installed, that copy trusts only
the new keys. A copy that never installs the transitional release refuses
everything signed with the new keys and has to be replaced by hand once
(download, check through another channel such as the GitHub repository's
`release-key.pub` and release checksums). The full procedure is in
[docs/release-key-ceremony.md](docs/release-key-ceremony.md).

If the private key is lost, the built-in key cannot be replaced remotely:
users must download a new build by hand and check it through another
channel. If it leaks, publish a notice on the site and GitHub, and ship a
release that changes the key as early as possible. The same holds for each
SLH-DSA key; a client trusts a file only when both halves are valid, so
losing or leaking one half alone does not let anyone install an update, but
it does stop genuine updates until the key is replaced.
