---
title: What we changed after the NSA advisory and the lattice papers
date: 2026-12-03
summary: What was published this week, what is confirmed and what is not, which parts of Varsto relied on classical cryptography alone, and what format 4 changes.
---
This week brought two sets of news about cryptography. In [our earlier post](https://varsto.net/blog/2026-12-01-post-quantum-encryption.html) we explained why Varsto uses post-quantum algorithms. This post is about what we found when we looked at the rest of the system, and what this release changes. It is a precaution, not a reaction to a known break.

## What was published

- On 2 December 2026 the Office of the National Cyber Director (ONCD), the NSA and CISA issued a joint statement. It says that discoveries by AI companies affect the security of some cryptography in use, and that the agencies assess these do not present an immediate and widespread threat. It names no algorithm.
- The NSA also published an advisory called "Immediate Actions to Push Toward Post-Quantum". It urges a move to post-quantum algorithms and sets no new deadline. We could not read the document itself. Our account of it relies on the joint statement and on public analysis.
- On 30 November 2026 Anthropic published four theoretical papers on lattice cryptography. The main result is a quantum algorithm for some structured-lattice problems. The authors describe it as asymptotic ("galactic") and not practical for the parameter sets of ML-KEM and ML-DSA. No classical improvement was reported. The Cryptography Incident Review Group advises continuing the post-quantum transition, using the highest parameter sets and designing for replaceable algorithms.
- Hash-based signatures and symmetric primitives, which includes XChaCha20-Poly1305, BLAKE3 and Argon2id, are not affected by anything published.

## What is not confirmed

The cryptographer Filippo Valsorda reads the wording of the advisory as a hint that 256-bit elliptic curves (P-256, X25519 and Ed25519) may be weaker than believed. The NSA has not confirmed this, and no agency says so. We do not know whether he is right. We mention it because it is the reason we did not want any part of Varsto to depend on those curves alone.

## What Varsto already had

Stored data and the signed record chain already needed both a classical and a post-quantum algorithm: Ed25519 together with ML-DSA, and X25519 together with ML-KEM. An attacker had to break both. So no stored data is known to be at risk either way.

## What we found

Going through the system with the question "what still relies on classical curves alone", we found five places:

- update signatures
- peer-to-peer transport
- the pairing exchange
- discovery beacons
- rendezvous slot ownership

None of these holds stored file data. They decide whether you can trust an update, a peer or a new device, and that is reason enough to treat them the same way.

## What changes in format 4

This describes what the release contains. Alpha vaults must be re-created, because there is no backward compatibility.

- **Updates.** Releases and daily builds carry two signatures: Ed25519 and the hash-based SLH-DSA-SHAKE-256s. The updater installs nothing unless both verify.
- **Peer-to-peer connections.** They use a hybrid key exchange of X25519 and ML-KEM-1024, in pure Rust with no new native dependency. Each connection is also bound to the device's hybrid key, so a stolen TLS certificate alone is not enough.
- **Larger parameters.** ML-KEM-1024 and ML-DSA-87 replace ML-KEM-768 and ML-DSA-65.
- **Replaceable algorithms.** Algorithms are tagged in records, and device keys can be rotated, so a future algorithm change does not need new devices.
- **Pairing.** It adds an ML-KEM exchange and requires you to confirm six words.
- **Rendezvous.** Slot owners are hybrid-signed.
- **Discovery beacons.** They use a symmetric MAC.
- **Passphrases.** The default memory cost of Argon2id on desktop rises to 256 MiB.
- **Dependencies.** A dependency security advisory was resolved.

## Honest limits

- The post-quantum libraries we use (RustCrypto ml-kem, ml-dsa and slh-dsa) have not been independently audited.
- Varsto itself is alpha software and has not been independently audited.
- HTTPS connections to storage providers depend on the providers' servers, not on Varsto. File contents are encrypted before they leave your device, but the connection itself is theirs to protect.
- Nobody can say what mathematics will find in ten years. This change reduces how much we depend on any one assumption. It is not a guarantee.

## What you can do

1. Update to the release that contains format 4.
2. Re-create your vault. Alpha vaults of an earlier format are not migrated.
3. Tell us if you find a problem. Ordinary bugs go to the [issues page](https://github.com/janttsu/varsto/issues). For a security problem, please follow the [security policy](../docs/security-policy.html) and do not open a public issue.

We will keep following the advisory, the review of the papers and what NIST recommends, and we will write again if the advice changes.
