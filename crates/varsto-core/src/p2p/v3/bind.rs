// SPDX-License-Identifier: AGPL-3.0-only
//! Session binding of format 4 (spec section 90): a device proves, on every
//! new connection, that the certificate it presented belongs to the K6 of a
//! trusted device.
//!
//! The TLS certificate of a device is a P-256 key kept on disk and pinned by
//! its hash. On its own it is a classical secret: whoever steals the file,
//! or breaks the curve, would be that device. So right after the handshake
//! each side sends a hybrid K6 signature (Ed25519 + ML-DSA-87, both halves
//! required) over this connection's TLS exporter, both certificate hashes
//! and both device ids. The client sends first (`GET /p2p/bind` with the
//! signature in `X-Varsto-Bind`), the server answers with its own over the
//! same fields under the other role. The server serves no request, and the
//! client sends no token, before the other side's signature has verified.
//!
//! The exporter is unique to the connection, so a binding recorded on one
//! connection is worthless on another; the role is part of the message, so
//! one side's signature cannot be played back as the other's.

use super::Id16;
use crate::algs;
use crate::crypto::{SigningKey, VerifyingKey};
use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

/// The path of the binding request.
pub const BIND_PATH: &str = "/p2p/bind";
/// The request header that carries the client's signature (hex).
pub const BIND_HEADER: &str = "X-Varsto-Bind";
/// The TLS exporter label the binding is made over (not the token's).
pub const BIND_EXPORTER_LABEL: &[u8] = b"EXPORTER-varsto-p2p-bind";

/// Which end of the connection a signature speaks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

impl Role {
    fn label(self) -> &'static [u8] {
        match self {
            Role::Client => b"client",
            Role::Server => b"server",
        }
    }
}

/// What a connection has proved: the device that signed for the other end,
/// shared by every request stream of the connection.
pub type Bound = Arc<Mutex<Option<Id16>>>;

/// The two certificate hashes and device ids of one connection, and its
/// binding exporter: everything a signature covers besides the role.
#[derive(Clone, Copy, Debug)]
pub struct Session {
    pub exporter: [u8; 32],
    pub client_cert: [u8; 32],
    pub server_cert: [u8; 32],
    pub client_device: Id16,
    pub server_device: Id16,
}

impl Session {
    fn message(&self, role: Role) -> Vec<u8> {
        crate::crypto::aad_for_format(
            crate::record::FORMAT,
            "p2p-bind",
            &[
                role.label(),
                &[algs::sig::ED25519_MLDSA87],
                &self.exporter,
                &self.client_cert,
                &self.server_cert,
                &self.client_device,
                &self.server_device,
            ],
        )
    }
}

/// This device's K6 and the K6 public keys of the trusted full devices:
/// what binds a connection to a device. Shared by the answering side
/// (`Responder`) and the asking side (`Client`).
pub struct Binder {
    me: Id16,
    signer: SigningKey,
    keys: RwLock<Arc<BTreeMap<Id16, VerifyingKey>>>,
}

impl std::fmt::Debug for Binder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Binder").finish_non_exhaustive()
    }
}

impl Binder {
    /// `signer` must be a hybrid K6: a classical-only key cannot bind.
    pub fn new(
        me: Id16,
        signer: SigningKey,
        keys: BTreeMap<Id16, VerifyingKey>,
    ) -> Result<Arc<Binder>> {
        if !signer.is_hybrid() {
            bail!("the device key has no post-quantum half; it cannot bind a session");
        }
        Ok(Arc::new(Binder {
            me,
            signer,
            keys: RwLock::new(Arc::new(keys)),
        }))
    }

    /// A binder with a fresh K6 that trusts no other device: for tests and
    /// for a listener that serves nobody yet.
    #[doc(hidden)]
    pub fn untrusting(me: Id16) -> Arc<Binder> {
        Binder::new(me, SigningKey::generate(), BTreeMap::new()).expect("a fresh key is hybrid")
    }

    pub fn me(&self) -> &Id16 {
        &self.me
    }

    /// Whether the K6 key of `device` is known.
    pub fn knows(&self, device: &Id16) -> bool {
        self.keys.read().unwrap().contains_key(device)
    }

    /// Replace the K6 keys of the trusted devices (after every directory
    /// read).
    pub fn set_keys(&self, keys: BTreeMap<Id16, VerifyingKey>) {
        *self.keys.write().unwrap() = Arc::new(keys);
    }

    /// This device's signature for `role` over `session`.
    pub fn sign(&self, role: Role, session: &Session) -> Vec<u8> {
        self.signer.sign(&session.message(role))
    }

    /// Check `sig` as the signature of `signer` for `role`. Only a hybrid
    /// key of a trusted device and a hybrid signature pass.
    pub fn verify(&self, role: Role, session: &Session, signer: &Id16, sig: &[u8]) -> Result<()> {
        let keys = self.keys.read().unwrap().clone();
        let Some(key) = keys.get(signer) else {
            bail!("no K6 key for the device that signed the binding");
        };
        if !key.is_hybrid() {
            bail!("the device's K6 has no post-quantum half");
        }
        key.verify(crate::crypto::SIG_ALG, &session.message(role), sig)
    }
}

/// The client's side of the binding for a connection: the `X-Varsto-Bind`
/// value to send.
pub fn client_header(binder: &Binder, session: &Session) -> String {
    hex::encode(binder.sign(Role::Client, session))
}

/// Finish the client's side: check the server's answer to the binding
/// request (its signature, under the server role).
pub fn client_finish(binder: &Binder, session: &Session, status: u16, body: &[u8]) -> Result<()> {
    if status != 200 {
        bail!(
            "the peer refused the session binding: {status} {}",
            String::from_utf8_lossy(&body[..body.len().min(200)])
        );
    }
    binder.verify(Role::Server, session, &session.server_device, body)
}

/// The server's side: check the client's signature in `header` and, when it
/// holds, return the answer body (the server's own signature).
pub fn server_answer(binder: &Binder, session: &Session, header: &str) -> Result<Vec<u8>> {
    let sig = hex::decode(header.trim()).map_err(|_| anyhow::anyhow!("binding is not hex"))?;
    binder.verify(Role::Client, session, &session.client_device, &sig)?;
    Ok(binder.sign(Role::Server, session))
}

/// Hash of a certificate given as hex (a peer record's pin).
pub fn cert_of_hex(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}
