// SPDX-License-Identifier: AGPL-3.0-only
//! Varsto core library, alpha-0.
//!
//! This is the first vertical slice of the design described in the project
//! plan: content-defined chunking, client-side authenticated encryption,
//! a local-folder storage backend, a per-device append-only signed ledger
//! that is replicated through the storage ("mailbox"), and a two-way folder
//! sync between devices that are never online at the same time.
//!
//! Everything here is **alpha**: formats may change without migration, and
//! the cryptography (hybrid Ed25519 + ML-DSA-87 signatures, X25519 + ML-KEM-1024
//! key encapsulation, XChaCha20-Poly1305) has not been reviewed independently.
//! Do not use it as the only copy of anything.

pub mod activity;
pub mod advice;
pub mod algs;
pub mod autoverify;
pub mod blockdev;
pub mod blockmap;
pub mod changes;
pub mod chunk_seal;
pub mod chunking;
pub mod conditions;
pub mod contacts;
pub mod crypto;
pub mod diskconf;
pub mod diskformat;
pub mod disksuggest;
pub mod engine;
pub mod events;
pub mod fingerprint;
pub mod freespace;
pub mod fsck3;
pub mod fsmeta;
pub mod gc3;
pub mod gopro;
pub mod help;
pub mod ids;
pub mod ignore_rules;
pub mod import;
pub mod import_remote;
pub mod kem;
pub mod ledger;
pub mod ledger3;
pub mod letterapi;
pub mod letterbox;
pub mod logging;
pub mod mailbox;
pub mod manifest;
pub mod manifest3;
pub mod media;
pub mod membership3;
pub mod messages;
pub mod names;
pub mod netbind;
pub mod netif;
pub mod notify;
pub mod old_records;
pub mod org;
pub mod p2p;
pub mod pack;
pub mod packs;
pub mod pair;
pub mod parverify;
pub mod placement;
pub mod policy;
pub mod pool;
pub mod pqkx;
pub mod price;
pub mod progress;
pub mod providers;
pub mod qr;
pub mod rclone;
pub mod rebuild3;
pub mod record;
pub mod records3;
pub mod recovery;
pub mod recovery_guide;
pub mod rendezvous;
pub mod replica;
pub mod restic;
pub mod round_records;
pub mod s3;
pub mod sanitize;
pub mod scrub;
pub mod scrub3;
pub mod service_lock;
pub mod share;
pub mod snapshot3;
pub mod staged_move;
pub mod storage;
pub mod storage_settings;
pub mod storage_share;
pub mod storages3;
pub mod strongroom;
pub mod thumbs;
pub mod transmission;
pub mod trash3;
pub mod util;
pub mod vault;
pub mod viz;
pub mod wakeups;
pub mod yielding;
pub mod youtube;

/// Storage layout version: the number in `vault.json` and `vault/meta.json`
/// (`"format_version"`), mixed into the associated data of every encrypted
/// object (`crypto.rs`) and shown by `varsto status` as "storage layout".
/// Changing it breaks every existing vault. It is a different number from
/// [`record::FORMAT`], the version of the signed records (algorithms and
/// record grammar); see `docs/spec/format-versions.md`, "Two numbers".
pub const FORMAT_VERSION: u16 = 3;

/// Why a vault of storage format `found` cannot be opened by this build, in
/// words a person can act on: an older vault (0.0.1-alpha.15 and the daily
/// builds before format 3 wrote format 2; 0.0.1-alpha.14 and earlier wrote
/// format 1) is not read and has to be created again; a newer one needs a
/// newer Varsto.
pub fn format_mismatch(found: u16) -> String {
    if found < FORMAT_VERSION {
        format!(
            "this vault uses storage format {found}, which this version of Varsto ({FORMAT_VERSION}) does not read \
             (0.0.1-alpha.15 wrote format 2). Recreate the vault: \
             run `varsto reset --yes` on this device, then `varsto init`, and sync your files into the new vault"
        )
    } else {
        format!(
            "this vault uses storage format {found}, which is newer than this version of Varsto reads ({FORMAT_VERSION}). \
             Update Varsto on this device"
        )
    }
}

/// Why a device stops at a storage that already holds a vault of another
/// storage format: its objects are not cleaned up or mixed with this
/// vault's.
pub fn storage_holds_other_format(storage: &str, found: u16) -> String {
    format!(
        "storage {storage} holds a vault of format {found}; use another bucket or directory, or delete it first"
    )
}

pub use engine::{Engine, FsckReport, PullReport, PushReport, StatusReport};
