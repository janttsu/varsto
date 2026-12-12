---
title: Alpha.18: format 4, the post-quantum chain, and letters to anyone
date: 2026-12-12
summary: A new records format with larger post-quantum keys, signed updates that need two signatures, hybrid connections between devices, key rotation, letters to any Varsto user, storage sharing between devices and a new rendezvous protocol. Vaults from alpha.17 and older cannot be read, so you create a new vault.
---
This is the release where you need to read the next section before you update. Alpha.18 writes records in a new format, format 4, and it cannot read what earlier alphas wrote. There is no migration. The changes behind that are the ones we described in [our post from 8 December](https://varsto.net/blog/2026-12-08-what-we-changed-after-the-nsa-advisory.html): the same work, now in a tagged release.

## Before you update

- **A vault made by alpha.17 or older cannot be opened.** Create a new vault (`varsto reset --yes`, then `varsto init`), add your folders again and pair your devices again. The files in your storages are not touched, and you do not have to delete or download anything by hand. There is simply no upgrade path in an alpha. This is still not a version for data you cannot afford to lose.
- **Alpha.17 and older clients cannot talk to the new rendezvous service**, and alpha.18 cannot use an old rendezvous server. The rendezvous protocol is now version 3. If you run your own rendezvous server, update it together with the clients.
- **Updates need two signatures.** A release or daily file that carries only one of the two is refused.
- **The old updater may install this version for you.** On Windows, a copy that was installed with the setup program checks for a new version once a day and installs it silently, unless you turned that off. Alpha.17 does that too, and it will see alpha.18 as an ordinary update. After it installs, the new version finds an alpha.17 vault, refuses it with a message and stays locked. Your files and the vault on disk are not touched, but you have to create a new vault before anything syncs. If you are not ready for that, run `varsto config auto-update off` (or clear the daily check in Settings) before alpha.18 reaches you. Elsewhere you update by hand, and nothing changes until you do.

If you open an old vault with alpha.18 anyway, you get one clear message instead of an error per record. It needs no passphrase and changes nothing. The command line, `varsto join`, the background service, the interface, the tray and the macOS menu bar all say the same thing, and the interface offers a button to start over. The service keeps running, locked, and leaves the folder copies of the old vault alone.

## Format 4

Signed records carry two signatures, Ed25519 and ML-DSA-87, and both must verify. Keys are sealed to devices with X25519 and ML-KEM-1024. Earlier alphas used the smaller sets, ML-DSA-65 and ML-KEM-768. Format 4 moves to the largest ones, which is what the advice after the lattice papers recommended. Every signature and sealed key names its algorithm, and the name is covered by the signature. A reader accepts exactly one set. A classical-only signature, a format 3 record, and any key, signature or ciphertext of the old sizes are refused.

The storage layout number stays 3. The records format is 4. `varsto status` now says both: `storage layout 3 records format 4`. New key files use Argon2id with 256 MiB of memory on computers and servers. Phones and existing files keep the 64 MiB floor. The [format notes](../docs/alpha-0-format.html) have the details.

## Updates that need two signatures

Every release and daily checksum list is signed twice: with Ed25519 (minisign) and with SLH-DSA-SHAKE-256s, a hash-based scheme that does not depend on elliptic curves or lattices. `varsto update` installs nothing unless both verify against keys built into the program, and the Android app's updater does the same. Release and daily keys are separate. A build older than alpha.18 checks only the Ed25519 signature, so the step from such a build to this one is protected by one signature.

## Device to device

Devices talk to each other only with a hybrid key exchange of X25519 and ML-KEM-1024. There is no fallback to a classical exchange: a device that cannot do it does not connect. Each connection is also bound to the devices' hybrid keys, so a stolen certificate key alone is not enough. The key exchange uses a private TLS code point, so only Varsto devices speak it.

Connections to storages and to the rendezvous service are different. Varsto offers the standard X25519MLKEM768 first and falls back to a classical exchange if the server cannot do it. File contents are encrypted before they leave your device, but that connection is only as strong as the server allows.

Pairing keeps the code-based exchange (SPAKE2) and adds a one-time X25519 and ML-KEM-1024 exchange, so a recorded pairing plus the code no longer opens anything. The joining device shows six words that cover its name and keys. You type them on the offering device, and it sends nothing until they match. `varsto pair offer --yes` is gone for that reason.

A device can now replace its keys without changing its identity (`varsto device rotate-keys --yes`). A new record, signed by the new and the old key, carries the new keys. The other devices follow the chain, and history signed under the old key still verifies. In a vault with other devices the rotation counts only after another device has endorsed it. Rotation is not recovery from a stolen key, because a thief who holds the current key can rotate first. The remedy is to remove the device.

## Letters to any Varsto user

Until now a letter could only go to your own devices or to someone who shares a folder with you. In alpha.18 you give a person a contact code (`varsto contact card`) and you write to each other through the rendezvous server named in the code. No shared vault, folder or storage is needed. The server holds letters in memory only, and the sender puts a letter again until a signed receipt comes back.

A contact is unverified until you have compared six words with the person. The first message from a stranger waits in a quarantine of at most 20 until you accept it, and you can choose who may write to you with `varsto letter policy contacts|quarantine|nobody`. A letter is plain text or a small formatted subset, which the receiver sanitises again: scripts, event handlers, images and unsafe links are dropped. On a phone, Letters now has its own place in the bottom bar with the unread count.

## Giving a storage to another device

An S3 storage can now be handed to another device of the vault without typing the credentials again. Either side starts: a device without the storage asks for it (`varsto storage request`), or the device that has it offers it (`varsto storage share`). The request carries a one-time key and six words that the asking device shows. The device that holds the credentials sends them only after its person types those six words, and it is never shown the expected words itself, so approving means comparing, not clicking through. A request lives 30 minutes by default and a grant works once. Only S3 storages can be given. After a device is removed, every remaining device marks its storages that have credentials, because the removed device may have held credentials that only another device knew. Replace them at the provider, then press "I have replaced them".

## Daily builds, on the phone too

The Android app can update itself. In Settings, Updates you choose **Release** or **Daily**, check now and install. The app downloads the package on an unmetered network, checks the signed list, the package name, the version and the signing certificate, waits for a running sync to end, and lets the system's installer do the rest. Linux arm64 now has daily builds as well, for the app and for the rendezvous server. Daily builds are development builds. They are signed, but they are not for data you cannot afford to lose.

## Rendezvous protocol 3

Every lookup, delete and claim now names the kind of slot it means. Before, a slot of one kind under a tag could hide or stand in for another: an introduction written under a contact card's tag could hide the card and offer a forged one for confirmation. The server keeps cards, letters and device slots apart, orders everything by arrival instead of by the time a client states, and shares each pool by client address and network, so a few addresses cannot hold all the places. A slot is owned by a hybrid Ed25519 and ML-DSA-87 key, and writing or deleting needs both signatures. Discovery beacons use a keyed MAC instead of an Ed25519 signature. This is not compatible with older clients or servers.

## Sync, phones and the rest

The changelog has the long list. The parts you will notice:

- A device that reaches no storage can sync peer to peer through a full device of the vault, and uploads its own changes when a storage answers again.
- Phones keep file names and changes syncing on any network and follow each folder's setting for blocks (Wi-Fi only by default). A folder's network rule can list the Wi-Fi networks to use or avoid.
- A phone can queue a YouTube or torrent import for a computer of the vault. `varsto import gopro` copies a GoPro camera over its own Wi-Fi and skips files you already have.
- Long syncs let other requests in between files, so the phone's camera upload and the buttons no longer wait with "Varsto is busy". Draining a storage downloads as little as it can.
- Pages show their last data while a sync holds the engine, and the logs can be shared on Android even if Varsto hangs.
- Varsto is now open source under the AGPL version 3 only, as we wrote on 30 November. Releases up to alpha.17 keep the licence they were released under.

## Honest limits

- Nothing here has been independently audited, neither Varsto nor the libraries it uses. `slh-dsa` and `spake2` are pre-release crates. The `ml-kem` crate is built without its `zeroize` feature, so secret key material is not wiped from memory when it is dropped.
- The device-to-device handshake with ML-KEM-1024 is written in Rust on top of rustls with a private code point. It has not been independently verified.
- HTTPS to storages and the rendezvous service has a classical fallback. The hybrid handshake to Cloudflare R2 has not been checked against the real endpoint.
- The beacon key is shared by the whole vault, not per device. `letterbox.json` is stored in plain text while the vault is locked.
- If the reading of the NSA advisory in our earlier post is right, the classical half of each hybrid adds little, and the protection rests on the post-quantum half. Nobody can say what mathematics will find in ten years.
- Key rotation is tested only for new keys of the same algorithms. We do not claim that a future change of algorithm will work without setting up devices again.

## What you can do

1. Decide whether to turn off automatic updates on Windows computers that still hold an alpha.17 vault, as described above.
2. Install alpha.18 from the [downloads page](https://varsto.net/downloads/) and create a new vault.
3. Pair your devices again, and update your own rendezvous server if you run one.
4. Tell us if you find a problem. Ordinary bugs go to the [issues page](https://github.com/janttsu/varsto/issues). For a security problem, follow the [security policy](../docs/security-policy.html) and do not open a public issue.
