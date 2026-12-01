---
title: Post-quantum encryption: why now, what Varsto uses, and is it still safe
date: 2026-12-01
summary: Why files kept for decades should be protected against quantum computers already, which algorithms Varsto uses, and what the lattice results Anthropic published yesterday mean for them.
---
Yesterday Anthropic published four research papers on lattice cryptography, the mathematics behind the new post-quantum encryption standards. One of them describes a quantum algorithm against that mathematics. Varsto uses those standards, so this is a good day to explain what Varsto does, why, and whether anything has changed.

The short answer: as far as anyone knows today, data encrypted with Varsto is safe, and Varsto does not rest on lattices alone.

## Why move to post-quantum encryption already

A large enough quantum computer would break the public-key algorithms almost everything uses today: RSA and elliptic curves, X25519 and Ed25519 among them. Nobody has such a machine yet, and nobody knows when one will exist. There are still three reasons not to wait.

- **Harvest now, decrypt later.** Encrypted data can be copied today and kept until it can be opened. What you store on someone else's disk or cloud is exactly the kind of data that can be copied.
- **Archives live long.** Photos, documents and backups are kept for decades. The encryption has to hold for as long as the data matters, not only until next year.
- **Migration is slow.** Changing the algorithms in formats, devices and software takes years. Starting after the threat is real is too late.

The standards are ready. In August 2024 NIST finalised ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) for key exchange, and ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) and SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) for signatures.

## What Varsto uses

Varsto has three layers of cryptography. The details are in the [format specification](../docs/alpha-0-format.html) and the [key hierarchy](../docs/key-hierarchy.html).

- **File contents, file names and metadata** are encrypted with XChaCha20-Poly1305 under 256-bit keys. Keys are derived from each other with BLAKE3, and a passphrase is stretched with Argon2id. This layer is symmetric. Quantum computers weaken symmetric encryption far less than public-key encryption, and 256-bit keys leave a wide margin.
- **Keys that travel to another device**, when you pair a new device or give someone access to a folder, are sealed with a hybrid of X25519 and ML-KEM-768. Both produce a secret, and the two secrets are hashed together into the key that is used.
- **Signatures** on device records and on the vault's signed records are a hybrid of Ed25519 and ML-DSA-65. A signature is accepted only if both parts verify.

The reason for the hybrids is simple. ML-KEM and ML-DSA are new, and X25519 and Ed25519 have been attacked without success for a long time, but a quantum computer would break them. With both together an attacker has to break both: the classical part, which takes a large quantum computer, and the post-quantum part, which takes an attack on lattices that nobody has.

Not everything is hybrid yet. For example, direct connections between your devices use TLS 1.3 with a classical key exchange, and release downloads are signed with Ed25519. File contents travel inside those connections as the same encrypted blocks that sit on your storages, so recording a connection today does not expose file contents later.

## What Anthropic published

According to the reports ([The Next Web](https://thenextweb.com/news/anthropic-claude-theoretical-attack-post-quantum-encryption), [Pasquale Pillitteri](https://pasqualepillitteri.it/en/news/38170/anthropic-lattice-attack-ml-kem)), one of the four papers gives a quantum algorithm that solves certain problems on structured lattices, the kind ML-KEM and ML-DSA are built on, faster than any method known before. The other three strengthen the theoretical case for unstructured lattices.

The speed-up is theoretical. It shows as the lattice dimension grows far beyond the sizes used in practice. At the sizes ML-KEM and ML-DSA use, the new algorithm costs far more than the attacks already known, and those were out of reach. The cryptographers who reviewed the work before publication called the attack "galactic". That holds even for the smallest parameter sets, ML-KEM-512 and ML-DSA-44. Varsto uses the middle ones, ML-KEM-768 and ML-DSA-65.

Anthropic itself says the results have no practical consequences for today's security systems, and it still counts both standards among the strongest public-key algorithms available. It also says its long-term confidence in structured lattices is lower than before. That is a fair summary: nothing is broken, but a new kind of attack exists where there was none, and attacks tend to improve. The proofs are new and still have to be checked by other cryptographers.

## Is data encrypted with Varsto safe?

As far as is known today, yes.

- **The file data is not affected at all.** The result is about lattices. XChaCha20-Poly1305, BLAKE3 and Argon2id have nothing to do with them.
- **ML-KEM-768 and ML-DSA-65 are not broken**, and the new algorithm is not close to breaking them.
- **Even a complete break of lattices would not be enough.** An attacker would still have to break X25519 or Ed25519, and that takes a large quantum computer that does not exist. This is the case hybrids are built for.

Two honest limits. Varsto is alpha software and its cryptographic design has not been reviewed by an outside party yet, so this post is about the choice of algorithms, not a guarantee about the implementation. And nobody can promise what mathematics will find in ten years.

## What we will do

We follow the review of the papers and what NIST recommends. If the advice becomes larger parameters or other foundations, such as HQC, the code-based key exchange NIST chose in 2025, or the hash-based SLH-DSA for signatures, Varsto will change.

The format is built with that in mind: every vault has a format version, and encrypted objects, signatures and sealed keys are bound to the algorithms they use, so a later format can use others. Varsto cannot switch algorithms in an existing vault today. A change would come as a new format version, and during the alpha a new format version has meant creating the vault again.

The advice from the cryptographers is the same as it was before yesterday's publication: keep moving to post-quantum encryption, use hybrids, and be ready to change algorithms. A quantum computer breaks RSA and elliptic curves far more easily than it breaks lattices.
