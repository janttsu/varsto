---
title: What we changed after the NSA advisory and the lattice papers
date: 2026-12-03
summary: What was published at the start of December, what is confirmed and what is not, which parts of Varsto relied on classical cryptography alone, and what the daily builds now contain.
---
The first days of December 2026 brought two sets of news about cryptography. In [our earlier post](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html) we explained why Varsto uses post-quantum algorithms. This post is about what we found when we looked at the rest of the system, and what we changed. The changes are in the daily build 20261206 and later. No tagged release contains them yet. The next tagged release will. It is a precaution, not a reaction to a known break.

## What was published

- On 30 November 2026 Anthropic published [four papers on lattice problems](https://github.com/anthropics/formal-math/tree/main/lattices). The first one describes a quantum algorithm for some structured-lattice problems. Its title calls the algorithm "galactic". The repository says that the results are asymptotic and that the algorithms are not practical for the parameter sets of ML-KEM and ML-DSA.
- On the same day the Cryptography Incident Review Group published [its first assessment](https://cirg.org/statements/1/) of these results. It says Anthropic reported no improvement in classical attacks on mainstream lattice cryptosystems. It recommends continuing the post-quantum transition, choosing the highest security level each application can support, using hybrids built on different mathematics, and designing systems so that one scheme can be replaced quickly.
- On 2 December 2026 the Office of the National Cyber Director (ONCD), the NSA and CISA issued a [joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities). It says that American AI companies have disclosed discoveries that affect the security of some cryptography in use, and that the agencies assess these do not present an immediate and widespread threat. It names no algorithm.
- The NSA also published [an advisory](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF). We could not read the document itself. What we say about it relies on the passages that Filippo Valsorda quotes in the post linked below. According to them, the NSA advises the owners, operators and vendors of national security systems to speed up the move to post-quantum cryptography immediately.
- Nothing we read names hash-based signatures or symmetric primitives such as XChaCha20-Poly1305, BLAKE3 and Argon2id. The papers are about lattices, and the reading described below is about elliptic curves.

## What is not confirmed

The cryptographer Filippo Valsorda [reads the advisory](https://words.filippo.io/nsa-advisory/) as saying that 256-bit elliptic curves (P-256, X25519 and Ed25519) are likely broken or significantly weaker than believed. This is his inference. He calls it reading between the lines. He bases it on a list he quotes from the advisory: the algorithms it tells operators to look for, as not approved, include EdDSA and elliptic curves other than P-384 and P-521. The joint statement names no algorithm, and we know of no agency that has confirmed his reading. We do not know whether he is right. We mention it because it is the reason we did not want any part of Varsto to depend on those curves alone.

On 3 December 2026 OpenSSH changed two defaults in its development tree. `ssh-keygen` now creates ECDSA P-384 keys by default instead of Ed25519 keys ([commit 5b63da24](https://github.com/openssh/openssh-portable/commit/5b63da24)). The hybrid of ML-DSA-44 and Ed25519 now comes first in the default order of signature algorithms, followed by ECDSA P-384 ([commit 0b47a8f6](https://github.com/openssh/openssh-portable/commit/0b47a8f6)). The commit messages give no reason. We cite them only as a change of defaults.

## What Varsto already had

Stored data and the signed record chain already needed both a classical and a post-quantum algorithm: Ed25519 together with ML-DSA-65, and X25519 together with ML-KEM-768. An attacker had to break both. So no stored data is known to be at risk either way.

## What we found

Going through the system with the question "what still relies on classical curves alone", we found five places:

- update signatures
- peer-to-peer transport
- the pairing exchange
- discovery beacons
- rendezvous slot ownership

None of these holds stored file data. They decide whether you can trust an update, a peer or a new device, and that is reason enough to treat them the same way.

## What we changed

Everything below is merged and is in the daily build 20261206 and later, unless a line says otherwise. Nothing old is readable. Vaults are created again, and there is no migration from an earlier format.

- **Updates.** The checksum list of every release and daily build needs two signatures: an Ed25519 signature in minisign format and the hash-based SLH-DSA-SHAKE-256s. `varsto update` installs nothing unless both verify against keys built into the program. Releases and daily builds have separate keys. The updater of the Android app checks both signatures too. It was merged after build 20261206, so it comes with the builds after that one. A build older than these changes still checks Ed25519 alone, so the first update from such a build is protected by one signature.
- **Peer-to-peer connections.** Devices talk to each other only with a hybrid key exchange of X25519 and ML-KEM-1024, in pure Rust with no new native dependency. There is no fallback to a classical exchange. Each connection is also bound to the devices' hybrid keys: each side signs a value that is unique to the connection, and nothing is served before the signature verifies. So a stolen certificate key alone is not enough.
- **Larger parameters.** Format 4 uses ML-KEM-1024 and ML-DSA-87 in place of ML-KEM-768 and ML-DSA-65. This follows the advice to choose the highest security level.
- **Algorithm tags.** Every signature and every sealed key names its algorithm, and the signature covers the name. Today a reader accepts exactly one set: Ed25519 with ML-DSA-87, and X25519 with ML-KEM-1024. Everything else is refused, including classical-only algorithms and the format 3 set.
- **Key rotation.** A device can replace its keys and keep its identity. In a vault with other devices the rotation counts only after another device has endorsed it. Only rotation to new keys of the same algorithms is tested. We do not claim that a future change of algorithm will work without setting up devices again.
- **Pairing.** Pairing keeps the exchange based on the code (SPAKE2) and adds a one-time exchange of X25519 and ML-KEM-1024. The joining device shows six words. You must type them on the offering device before it sends anything.
- **Rendezvous.** A slot is owned by a hybrid key, Ed25519 with ML-DSA-87. Writing and deleting need both signatures. This is rendezvous protocol 2. Older clients and servers do not work with it.
- **Discovery beacons.** They carry a symmetric MAC (keyed BLAKE3) under a key derived from the vault key, instead of an Ed25519 signature.
- **Passphrases.** New key files on desktops and servers use Argon2id with 256 MiB of memory and three passes. Phones use 64 MiB, which is also the lowest value Varsto accepts.
- **Dependencies.** `ed25519-dalek` is now version 3 and `curve25519-dalek` version 5.1. This resolves the advisory [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html).

## Honest limits

- If Valsorda is right, the classical half of each hybrid adds little. The protection then rests on the post-quantum half: ML-KEM-1024, ML-DSA-87 and, for updates, SLH-DSA.
- The post-quantum libraries we use have not been independently audited: RustCrypto `ml-kem` 0.3.2, `ml-dsa` 0.1.1 and `slh-dsa` 0.2.0-rc.5. Two of our cryptographic dependencies are pre-release versions: `slh-dsa` 0.2.0-rc.5 and `spake2` 0.5.0-pre.0, which pairing uses.
- Varsto itself is alpha software. No external audit of Varsto exists.
- Symmetric cryptography is unchanged: XChaCha20-Poly1305, BLAKE3 and Argon2id.
- Key rotation is not recovery from a stolen key. A thief who holds the current key can rotate first. The remedy is to remove the device. A vault with a single device has no other device to endorse a rotation, so endorsement does not protect it.
- The peer-to-peer key exchange uses a private TLS code point. It is not a standard group, and only Varsto devices speak it.
- For HTTPS connections to storage providers and to the rendezvous service, Varsto offers the standard hybrid group X25519MLKEM768 first. If the server does not support it, the connection falls back to a classical key exchange. File contents are encrypted before they leave your device, but the connection itself is only as strong as the server allows.
- Nobody can say what mathematics will find in ten years. This change reduces how much we depend on any one assumption. It is not a guarantee.

## What you can do

1. Install the daily build 20261206 or a later one from the [daily builds page](../daily/index.html), or wait for the next tagged release. Daily builds are development builds and are not for data you cannot afford to lose.
2. Create your vault again. Vaults of an earlier format cannot be read and are not migrated.
3. Tell us if you find a problem. Ordinary bugs go to the [issues page](https://github.com/janttsu/varsto/issues). For a security problem, please follow the [security policy](../docs/security-policy.html) and do not open a public issue.

We will keep following the advisory, the review of the papers and what NIST recommends, and we will write again if the advice changes.
