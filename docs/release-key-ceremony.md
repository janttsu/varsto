# Beta key ceremony on an offline Raspberry Pi

During the alpha the release keys (Ed25519 and SLH-DSA-SHAKE-256s) are held by
the maintainer's tooling on the online build machine, and releases are signed
there (see [RELEASING.md](https://github.com/janttsu/varsto/blob/main/RELEASING.md)). That is not an offline ceremony:
the alpha keys are a lower-assurance trust root, and a valid signature shows
only that a build came from the maintainer's tooling.

With the beta, the project makes **new release keys on an offline Raspberry
Pi** and signs every release there. This page is the procedure. It covers the
release keys only. The daily keys (`VARSTO_DAILY_KEY`, `VARSTO_DAILY_SLH_KEY`)
stay CI secrets of the `daily` environment and never go on the Pi. The Android
signing keystore is a different secret with a different job (it makes the APK
installable over the previous one) and is not part of this ceremony.

## 1. Prepare the Pi

1. Use a Pi that does nothing else. Write a fresh OS image to a new SD card
   (or an SSD). Download the image and its published checksum on another
   machine, compare the SHA-256 (`sha256sum -c`), and only then write it.
2. First boot with a keyboard and screen. Install nothing from the network on
   the Pi itself: everything it needs (OpenSSL 3, `sha256sum`, `coreutils`,
   `cryptsetup` or another disk-encryption tool) must come with the image or
   arrive on the USB stick.
3. After setup, cut the network for good: disable Wi-Fi and Bluetooth in the
   firmware (`dtoverlay=disable-wifi` and `dtoverlay=disable-bt` in
   `config.txt`), disable the services (`rfkill block all`, `systemctl disable
   --now wpa_supplicant bluetooth`), and never plug in Ethernet again. Check
   with `ip link` that no interface other than `lo` is up.
4. Keep the Pi, the card and the backups where only the maintainer can reach
   them.

## 2. Build the tools elsewhere and carry them over

The Pi needs the checksum list signer (`scripts/sign-release.sh`) and the
SLH-DSA tool (`tools/varsto-slh`); it does not need Varsto itself.

1. On an online machine check out the tagged source (`git checkout
   v<version>`; the tag is the one the keys will first sign, or the latest
   tag).
2. Build the tool for the Pi's architecture:
   `cargo build --release --locked --manifest-path tools/varsto-slh/Cargo.toml`
   (add `--target aarch64-unknown-linux-musl` when cross-building). The tool
   is pure Rust, no native code.
3. Build it a second time on a different machine and compare the SHA-256 of
   the two binaries. CI builds `tools/varsto-slh` for the daily signing job
   but does not publish the binary, so there is no CI hash to compare with;
   Rust builds are not guaranteed to be byte-identical, so when the hashes
   differ, read the diff of the tag against the previous reviewed state
   instead of trusting either blindly.
4. Copy the repository checkout (a `git archive` of the tag is enough: it
   holds `scripts/sign-release.sh`, `release-key.pub`, `release-key-slh.pub`)
   and the built `varsto-slh` to a USB stick. Write down the SHA-256 of
   every file on the stick, and compare them on the Pi after mounting it
   read-only.

## 3. Generate the keys on the Pi

Work in a directory outside any git work tree on an encrypted volume (LUKS, or
a directory that you encrypt at rest as in step 4). Use OpenSSL 3.

```
umask 077
D=/mnt/keys                       # the encrypted volume
openssl genpkey -algorithm ed25519 -aes-256-cbc -out $D/release-key.pem
openssl rand -hex 8 > $D/release-key.id
VARSTO_RELEASE_KEY=$D/release-key.pem scripts/sign-release.sh --public-key > $D/release-key.pub.new

S=./varsto-slh
$S keygen --kind release --secret-out $D/release-slh.key --public-out $D/release-key-slh.pub.new
```

`genpkey -aes-256-cbc` protects the Ed25519 file with a passphrase; OpenSSL
asks for it at every use, so signing prompts several times. The SLH-DSA
secret file made by `varsto-slh keygen` is not passphrase-protected by the
tool (mode 600, never overwritten, refuses to sit in a git work tree), so
the protection for it is the encrypted volume, or encrypt it yourself, for
example with `openssl enc -aes-256-cbc -pbkdf2`, and decrypt it into a
`tmpfs` for each signing only. Use a long passphrase that exists only in
your memory and in the sealed backup in step 4.

Check both public files with a test signature of a throwaway file before
anything else depends on them (see step 7 for the commands, on a copy of the
repository where `release-key.pub` and `release-key-slh.pub` are the new
files).

## 4. Back up, twice, and test the restore

1. Make **two** offline backups of the private files (both `.pem` and `.id`,
   and `release-slh.key`), each on its own encrypted USB stick or card, kept
   in two different places. Neither is ever plugged into an online machine.
2. Restore test: on the Pi, restore from each backup into an empty
   directory, run `--public-key` and `varsto-slh public --kind release
   --secret <file>`, and check that both match the public files you made.
3. Never put a passphrase on the same medium as its key.

## 5. Export only the public keys

Copy `release-key.pub.new` and `release-key-slh.pub.new` to a fresh USB stick
(nothing else, never the private files) and unmount it. On an online machine
check the public files, then open a pull request that replaces
`release-key.pub` and `release-key-slh.pub`. Say in the pull request the new
key ids, and publish them in a second place too (the site and the release
notes), so people can compare a key through more than one channel.

## 6. Moving installed copies to the new keys

What the code does (`crates/varsto-cli/src/update.rs`): the updater pins one
release key pair, compiled in from `release-key.pub` and
`release-key-slh.pub`. It has no list of trusted keys and nothing reads a new
key from a manifest or a signature; a signature made with any other key is
refused. So there is **no remote key switch inside the updater**, but a
switch still works through a binary:

1. Build one **transitional release** whose binary has the **new** public
   keys compiled in (the pull request of step 5 merged).
2. Sign that release's `SHA256SUMS` and `manifest.json` with the **old** keys
   (both signatures), so existing copies accept it. The signing script reads
   the public keys from `release-key.pub` and `release-key-slh.pub` at the
   root of the checkout it runs from and refuses a key that does not match
   them, and `website/deploy.sh` verifies against them, so for this one
   release run the signing and the verification from a checkout that holds
   the **old** public files. The signature does not depend on the rest of
   the tree.
3. An installed copy that installs the transitional release now trusts only
   the new keys. From the next release on, sign on the Pi with the new keys.
4. A copy that never installs the transitional release (for example one that
   was off for a long time) will refuse every release signed with the new
   keys, because the updater only looks at the newest release. Those users
   must download a new build once by hand and check it through another
   channel: `varsto verify-release --github`, the public keys in the GitHub
   repository and the release checksums. Say so in the release notes.

Keep the old keys until the transitional release has been out for a while,
then destroy them securely.

## 7. Signing each release on the Pi

CI builds and attaches the unsigned release set (`SHA256SUMS`,
`manifest.json` and the archives) to a draft GitHub release. The Pi never
downloads anything.

1. On an online machine download the release set, check every file against
   `SHA256SUMS`, and compare `SHA256SUMS` and `manifest.json` with the draft
   release.
2. Copy `SHA256SUMS` and `manifest.json` (and the files they list, if you
   want the script to check them) to a USB stick and mount it on the Pi.
   `scripts/sign-release.sh` checks that every listed file is present next
   to the list, so either bring the whole set or sign a copy of the list in a
   directory that has the files.
3. Sign with both keys, in the unpacked tagged checkout on the Pi:

   ```
   VARSTO_RELEASE_KEY=$D/release-key.pem VARSTO_RELEASE_SLH_KEY=<decrypted release-slh.key> \
     VARSTO_SLH=./varsto-slh scripts/sign-release.sh <dir>/SHA256SUMS
   scripts/sign-release.sh --verify <dir>/SHA256SUMS
   ```

   This writes `SHA256SUMS.sig`, `SHA256SUMS.slh` and, for the manifest,
   `manifest.json.minisig` and `manifest.json.slh`.
4. Copy the signature files, and only them, back to the USB stick. Take the
   stick to the online machine, put the files next to the release set, run
   `scripts/sign-release.sh --verify`, then
   `varsto verify-release <archive> --github` against the published release,
   and upload the signatures to the GitHub release and the site as the steps
   in [RELEASING.md](https://github.com/janttsu/varsto/blob/main/RELEASING.md) do (`website/publish-ci-release.sh`
   needs the keys for its signing step, so on the beta flow take the
   signatures from the stick, not from the script).
5. Wipe the decrypted SLH-DSA key from the `tmpfs`, unmount the encrypted
   volume and power the Pi off.

## 8. Key loss or compromise

* **One backup lost, the other intact:** make a new backup from the intact one
  (on the Pi), restore-test it, replace the lost medium.
* **Both backups and the Pi lost, or the passphrase forgotten:** the keys
  cannot be recovered and the built-in key cannot be replaced remotely.
  Make new keys on a Pi (steps 1 to 5) and ship the new public keys in a
  build that every user installs by hand once and checks through the GitHub
  repository and release checksums. Updates stop until that happens.
* **Suspected leak** (a private file or passphrase seen outside the Pi, the
  Pi connected to a network, a backup stolen): treat as compromised. Publish
  a notice on the site and on GitHub at once, make new keys, and ship a
  transitional release as in step 6 as early as possible, signed with the
  old keys while they still are the only ones copies trust. A client trusts
  a file only when both halves are valid, so a leak of one half alone does
  not let anyone install a fake update, but it does stop genuine updates
  once the other half must also be replaced.

## What this does not give

It does not make the updater accept two keys at once, it does not protect
against a compromise of the machine that builds the release set (the
signature then covers a bad set, which is why step 7 compares the set with
the draft release and with the second channel), and the SLH-DSA
implementation has not been independently audited (see
[RELEASING.md](https://github.com/janttsu/varsto/blob/main/RELEASING.md)).
