// SPDX-License-Identifier: AGPL-3.0-only
//! The algorithm registry of storage format 4.
//!
//! Every signature and every KEM body names the algorithm that made it with
//! one byte: `sig_alg` in the record envelope and the leading tag of a
//! `kem:` body. The tag is covered by the signature (`sig_alg` is part of
//! the signed message) and by the body's associated data, so neither can be
//! swapped without breaking both. A reader accepts exactly the ids this
//! registry lists as current; an unknown id, an id that names a
//! classical-only scheme and an id retired by an earlier format are all
//! refused, so an attacker cannot talk a reader down to a weaker scheme.
//!
//! Ids are never reused: a retired id stays in the table, refused.

use std::fmt;

/// Signature algorithm ids (`sig_alg`).
pub mod sig {
    /// Ed25519 alone. Classical-only: never accepted in a record.
    pub const ED25519: u8 = 0;
    /// Ed25519 + ML-DSA-65, the format 3 scheme. Retired.
    pub const ED25519_MLDSA65: u8 = 1;
    /// Ed25519 + ML-DSA-87: both halves required. The only current id.
    pub const ED25519_MLDSA87: u8 = 2;
}

/// KEM algorithm ids (the first byte of a `kem:` body).
pub mod kem {
    /// X25519 alone. Classical-only: never accepted.
    pub const X25519: u8 = 0;
    /// X25519 + ML-KEM-768, the format 3 scheme. Retired.
    pub const X25519_MLKEM768: u8 = 1;
    /// X25519 + ML-KEM-1024: both halves combined. The only current id.
    pub const X25519_MLKEM1024: u8 = 2;
}

/// Why an algorithm id is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlgRefusal {
    /// Not in the registry.
    Unknown(u8),
    /// Names a scheme without a post-quantum half.
    ClassicalOnly(u8),
    /// Was current in an earlier format.
    Retired(u8),
}

impl fmt::Display for AlgRefusal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            AlgRefusal::Unknown(id) => write!(f, "unknown algorithm id {id}"),
            AlgRefusal::ClassicalOnly(id) => {
                write!(f, "algorithm id {id} is classical-only and not accepted")
            }
            AlgRefusal::Retired(id) => write!(f, "algorithm id {id} belongs to an older format"),
        }
    }
}

impl std::error::Error for AlgRefusal {}

/// Accept a `sig_alg` id: only the current hybrid scheme passes.
pub fn check_sig_alg(id: u8) -> Result<u8, AlgRefusal> {
    match id {
        sig::ED25519_MLDSA87 => Ok(id),
        sig::ED25519 => Err(AlgRefusal::ClassicalOnly(id)),
        sig::ED25519_MLDSA65 => Err(AlgRefusal::Retired(id)),
        other => Err(AlgRefusal::Unknown(other)),
    }
}

/// Accept a KEM id: only the current hybrid scheme passes.
pub fn check_kem_alg(id: u8) -> Result<u8, AlgRefusal> {
    match id {
        kem::X25519_MLKEM1024 => Ok(id),
        kem::X25519 => Err(AlgRefusal::ClassicalOnly(id)),
        kem::X25519_MLKEM768 => Err(AlgRefusal::Retired(id)),
        other => Err(AlgRefusal::Unknown(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_current_hybrid_ids_pass() {
        assert_eq!(check_sig_alg(sig::ED25519_MLDSA87), Ok(2));
        assert_eq!(check_kem_alg(kem::X25519_MLKEM1024), Ok(2));
        assert_eq!(check_sig_alg(0), Err(AlgRefusal::ClassicalOnly(0)));
        assert_eq!(check_kem_alg(0), Err(AlgRefusal::ClassicalOnly(0)));
        assert_eq!(check_sig_alg(1), Err(AlgRefusal::Retired(1)));
        assert_eq!(check_kem_alg(1), Err(AlgRefusal::Retired(1)));
        for id in 3..=255u8 {
            assert_eq!(check_sig_alg(id), Err(AlgRefusal::Unknown(id)));
            assert_eq!(check_kem_alg(id), Err(AlgRefusal::Unknown(id)));
        }
    }
}
