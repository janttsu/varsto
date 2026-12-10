// SPDX-License-Identifier: AGPL-3.0-only
//! Hybrid post-quantum key exchange for rustls, in pure Rust.
//!
//! rustls ships post-quantum groups only for its aws-lc provider, which
//! needs a C toolchain and cmake: not welcome in the Android, iOS and
//! Windows cross builds. This module builds the same groups on what the
//! crate has already: the ring X25519 group of rustls and the RustCrypto
//! `ml-kem` crate (unaudited; the X25519 half keeps the exchange as strong
//! as classical TLS if the lattice half is ever broken, and the ML-KEM
//! half keeps it private if X25519 is).
//!
//! Two groups, one implementation:
//!
//! - [`X25519MLKEM768`]: the standard group (code point `0x11EC`) that
//!   browsers and servers offer. Used for HTTPS to storages and to the
//!   rendezvous service, where the remote end is not ours: the provider
//!   [`https_provider`] prefers it and falls back to plain X25519 and the
//!   NIST curves, because a server that has not adopted it must still work.
//! - [`X25519MLKEM1024`]: X25519 with ML-KEM-1024 on a private-use code
//!   point ([`P2P_GROUP_CODEPOINT`]). Used between Varsto devices, where
//!   both ends are ours: the provider [`p2p_provider`] offers and accepts
//!   this group and no other, so a client or server without it, or one
//!   limited to classical groups, fails the handshake instead of falling
//!   back.
//!
//! Wire format of both, as in draft-ietf-tls-ecdhe-mlkem: the client share
//! is the ML-KEM encapsulation key followed by the X25519 public key, the
//! server share is the ML-KEM ciphertext followed by its X25519 public key,
//! and the shared secret is the ML-KEM secret followed by the X25519 secret.

use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024, MlKem768};
use rand::RngCore;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use std::marker::PhantomData;
use std::sync::Arc;
use zeroize::Zeroize;

/// The private-use TLS group code point of X25519 + ML-KEM-1024
/// (`ecdhe_private_use`, `0xFE00..=0xFEFF`, RFC 8446 section 4.2.7). Only
/// Varsto devices speak it.
pub const P2P_GROUP_CODEPOINT: u16 = 0xFE4B;

const X_LEN: usize = 32;
const SEED_LEN: usize = 64;

/// One ML-KEM parameter set.
pub trait Pq: std::fmt::Debug + Send + Sync + 'static {
    /// Encapsulation key length.
    const EK_LEN: usize;
    /// Ciphertext length.
    const CT_LEN: usize;
    /// A key from a fresh seed: `(seed, encapsulation key)`.
    fn generate() -> ([u8; SEED_LEN], Vec<u8>);
    /// The shared secret of `ct` under the key of `seed`. ML-KEM never
    /// fails here: a damaged ciphertext gives an unrelated secret.
    fn decapsulate(seed: &[u8; SEED_LEN], ct: &[u8]) -> Result<[u8; 32], Error>;
    /// A ciphertext for `ek` and its shared secret.
    fn encapsulate(ek: &[u8]) -> Result<(Vec<u8>, [u8; 32]), Error>;
}

fn bad_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

macro_rules! pq_params {
    ($name:ident, $param:ty, $ek:expr, $ct:expr) => {
        /// ML-KEM parameter set marker.
        #[derive(Debug)]
        pub struct $name;
        impl Pq for $name {
            const EK_LEN: usize = $ek;
            const CT_LEN: usize = $ct;
            fn generate() -> ([u8; SEED_LEN], Vec<u8>) {
                let mut seed = [0u8; SEED_LEN];
                rand::rngs::OsRng.fill_bytes(&mut seed);
                let dk = DecapsulationKey::<$param>::from_seed(ml_kem::Seed::from(seed));
                (seed, dk.encapsulation_key().to_bytes().to_vec())
            }
            fn decapsulate(seed: &[u8; SEED_LEN], ct: &[u8]) -> Result<[u8; 32], Error> {
                let dk = DecapsulationKey::<$param>::from_seed(ml_kem::Seed::from(*seed));
                let ct = ml_kem::Ciphertext::<$param>::try_from(ct).map_err(|_| bad_share())?;
                let ss = dk.decapsulate(&ct);
                let mut out = [0u8; 32];
                out.copy_from_slice(ss.as_slice());
                Ok(out)
            }
            fn encapsulate(ek: &[u8]) -> Result<(Vec<u8>, [u8; 32]), Error> {
                let enc = ml_kem::Key::<EncapsulationKey<$param>>::try_from(ek)
                    .map_err(|_| bad_share())?;
                let ek = EncapsulationKey::<$param>::new(&enc).map_err(|_| bad_share())?;
                let mut m = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut m);
                let (ct, ss) = ek.encapsulate_deterministic(&ml_kem::B32::from(m));
                m.zeroize();
                let mut out = [0u8; 32];
                out.copy_from_slice(ss.as_slice());
                Ok((ct.to_vec(), out))
            }
        }
    };
}

pq_params!(Mlkem768, MlKem768, 1184, 1088);
pq_params!(Mlkem1024, MlKem1024, 1568, 1568);

/// A hybrid group: X25519 (the ring group of rustls) with ML-KEM `P`.
#[derive(Debug)]
pub struct Hybrid<P: Pq> {
    group: NamedGroup,
    /// Offer the plain X25519 share beside the hybrid one in the client
    /// hello (saves a round trip against a server without the hybrid).
    with_classical: bool,
    _p: PhantomData<P>,
}

/// X25519 + ML-KEM-768, the standard group `X25519MLKEM768` (`0x11EC`).
pub static X25519MLKEM768: Hybrid<Mlkem768> = Hybrid {
    group: NamedGroup::X25519MLKEM768,
    with_classical: true,
    _p: PhantomData,
};

/// X25519 + ML-KEM-1024 on the private-use code point
/// [`P2P_GROUP_CODEPOINT`], for device-to-device sessions.
pub static X25519MLKEM1024: Hybrid<Mlkem1024> = Hybrid {
    group: NamedGroup::Unknown(P2P_GROUP_CODEPOINT),
    with_classical: false,
    _p: PhantomData,
};

fn ring_x25519() -> &'static dyn SupportedKxGroup {
    rustls::crypto::ring::kx_group::X25519
}

fn join(pq: &[u8], x: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pq.len() + x.len());
    out.extend_from_slice(pq);
    out.extend_from_slice(x);
    out
}

fn secret(mut pq: [u8; 32], x: &SharedSecret) -> SharedSecret {
    let mut buf = join(&pq, x.secret_bytes());
    pq.zeroize();
    let s = SharedSecret::from(buf.as_slice());
    buf.zeroize();
    s
}

impl<P: Pq> SupportedKxGroup for Hybrid<P> {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (seed, ek) = P::generate();
        let x = ring_x25519().start()?;
        let share = join(&ek, x.pub_key());
        Ok(Box::new(Active::<P> {
            group: self.group,
            with_classical: self.with_classical,
            seed: Seed(seed),
            x,
            share,
            _p: PhantomData,
        }))
    }

    /// The server side: encapsulate to the client's share.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != P::EK_LEN + X_LEN {
            return Err(bad_share());
        }
        let (ek, client_x) = client_share.split_at(P::EK_LEN);
        let (ct, pq_ss) = P::encapsulate(ek)?;
        let x = ring_x25519().start()?;
        let pub_key = join(&ct, x.pub_key());
        let x_ss = x.complete(client_x)?;
        Ok(CompletedKeyExchange {
            group: self.group,
            pub_key,
            secret: secret(pq_ss, &x_ss),
        })
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.group
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Seed([u8; SEED_LEN]);

impl Drop for Seed {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

struct Active<P: Pq> {
    group: NamedGroup,
    with_classical: bool,
    seed: Seed,
    x: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
    _p: PhantomData<P>,
}

impl<P: Pq> ActiveKeyExchange for Active<P> {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != P::CT_LEN + X_LEN {
            return Err(bad_share());
        }
        let (ct, peer_x) = peer.split_at(P::CT_LEN);
        let pq_ss = P::decapsulate(&self.seed.0, ct)?;
        let this = *self;
        let x_ss = this.x.complete(peer_x)?;
        Ok(secret(pq_ss, &x_ss))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        self.group
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.with_classical
            .then(|| (NamedGroup::X25519, self.x.pub_key()))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let this = *self;
        this.x.complete(peer)
    }
}

/// Provider for HTTPS to servers we do not control (storages, the
/// rendezvous service): X25519MLKEM768 first, then the classical groups
/// of the ring provider, so a server without the hybrid still works.
pub fn https_provider() -> Arc<CryptoProvider> {
    let mut p = rustls::crypto::ring::default_provider();
    p.kx_groups.insert(0, &X25519MLKEM768);
    Arc::new(p)
}

/// Provider for device-to-device sessions: the one private group
/// X25519 + ML-KEM-1024, nothing classical. A peer that does not offer it
/// gets a handshake failure.
pub fn p2p_provider() -> Arc<CryptoProvider> {
    let mut p = rustls::crypto::ring::default_provider();
    p.kx_groups = vec![&X25519MLKEM1024];
    Arc::new(p)
}

/// The `ureq` TLS settings that use [`https_provider`].
pub fn ureq_tls() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(https_provider())
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known answer from an independent implementation (OpenSSL 4.1): the
    /// ML-KEM-768 key of the seed 0xab x 64, a ciphertext it encapsulated
    /// and the shared secret it recovered. The 768 set is the one the
    /// standard group uses, so this also pins the shared generic code.
    #[test]
    fn ml_kem_768_known_answer() {
        use sha2::{Digest, Sha256};
        let seed = [0xabu8; SEED_LEN];
        let dk = DecapsulationKey::<MlKem768>::from_seed(ml_kem::Seed::from(seed));
        let ek = dk.encapsulation_key().to_bytes();
        assert_eq!(ek.len(), Mlkem768::EK_LEN);
        assert_eq!(
            hex::encode(Sha256::digest(ek.as_slice())),
            "0a8d2f792f82296853ebe3d38cb87aa98ce2b0dbbde48f751830a092b55f0ed2"
        );
        let ct = hex::decode(include_str!("testdata/ml-kem-768-ct.hex").trim()).unwrap();
        assert_eq!(ct.len(), Mlkem768::CT_LEN);
        let ss = Mlkem768::decapsulate(&seed, &ct).unwrap();
        assert_eq!(
            hex::encode(ss),
            "2988ee35a95471b1b6a6e6efb3cba1462638d7a94cee406c4250f110d01c5249"
        );
    }

    fn roundtrip<P: Pq>(group: &Hybrid<P>) {
        let client = group.start().unwrap();
        let share = client.pub_key().to_vec();
        assert_eq!(share.len(), P::EK_LEN + X_LEN);
        let done = group.start_and_complete(&share).unwrap();
        assert_eq!(done.pub_key.len(), P::CT_LEN + X_LEN);
        assert_eq!(done.group, group.name());
        let got = client.complete(&done.pub_key).unwrap();
        assert_eq!(got.secret_bytes(), done.secret.secret_bytes());
        assert_eq!(got.secret_bytes().len(), 64);
        // A short or long share is refused, on either side.
        assert!(group.start_and_complete(&share[1..]).is_err());
        assert!(group.start().unwrap().complete(&done.pub_key[1..]).is_err());
        // A damaged ciphertext (or X25519 key) gives another secret or
        // an error, never the same one.
        let client = group.start().unwrap();
        let done = group.start_and_complete(client.pub_key()).unwrap();
        let mut bad = done.pub_key.clone();
        bad[3] ^= 1;
        if let Ok(s) = client.complete(&bad) {
            assert_ne!(s.secret_bytes(), done.secret.secret_bytes());
        }
    }

    #[test]
    fn both_groups_agree() {
        roundtrip(&X25519MLKEM768);
        roundtrip(&X25519MLKEM1024);
    }

    #[test]
    fn groups_are_what_the_providers_offer() {
        assert_eq!(X25519MLKEM768.name(), NamedGroup::X25519MLKEM768);
        assert_eq!(u16::from(X25519MLKEM768.name()), 0x11EC);
        assert_eq!(u16::from(X25519MLKEM1024.name()), P2P_GROUP_CODEPOINT);
        assert!((0xFE00..=0xFEFF).contains(&P2P_GROUP_CODEPOINT));
        let https = https_provider();
        assert_eq!(https.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(https
            .kx_groups
            .iter()
            .any(|g| g.name() == NamedGroup::X25519));
        let p2p = p2p_provider();
        assert_eq!(p2p.kx_groups.len(), 1);
        assert_eq!(u16::from(p2p.kx_groups[0].name()), P2P_GROUP_CODEPOINT);
    }

    // ----- handshakes ---------------------------------------------------------

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};

    /// Accepts any server certificate: the tests here are about the key
    /// exchange, not about who the server is.
    #[derive(Debug)]
    struct AcceptAny(Arc<CryptoProvider>);

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls12_signature(
                m,
                c,
                d,
                &self.0.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls13_signature(
                m,
                c,
                d,
                &self.0.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    fn client(provider: Arc<CryptoProvider>) -> ClientConnection {
        let cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth();
        ClientConnection::new(Arc::new(cfg), "varsto".try_into().unwrap()).unwrap()
    }

    fn server(provider: Arc<CryptoProvider>) -> ServerConnection {
        let id = crate::p2p::quic::Identity::generate().unwrap();
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(id.cert.clone())],
                PrivateKeyDer::Pkcs8(id.key.clone().into()),
            )
            .unwrap();
        ServerConnection::new(Arc::new(cfg)).unwrap()
    }

    /// Run both ends against each other in memory. On success the group
    /// each side negotiated; on failure the first error.
    fn handshake(
        c: &mut ClientConnection,
        s: &mut ServerConnection,
    ) -> Result<(NamedGroup, NamedGroup), Error> {
        for _ in 0..20 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                s.read_tls(&mut buf.as_slice()).unwrap();
                s.process_new_packets()?;
            }
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                c.read_tls(&mut buf.as_slice()).unwrap();
                c.process_new_packets()?;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok((
                    c.negotiated_key_exchange_group().unwrap().name(),
                    s.negotiated_key_exchange_group().unwrap().name(),
                ));
            }
        }
        Err(Error::General("handshake did not finish".into()))
    }

    #[test]
    fn https_still_reaches_a_server_that_speaks_only_tls_1_2() {
        // ureq offers every TLS version; the hybrid group exists in 1.3 only.
        let id = crate::p2p::quic::Identity::generate().unwrap();
        let cfg = ServerConfig::builder_with_provider(stock())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(id.cert.clone())],
                PrivateKeyDer::Pkcs8(id.key.clone().into()),
            )
            .unwrap();
        let mut s = ServerConnection::new(Arc::new(cfg)).unwrap();
        let mut c = client(https_provider());
        let got = handshake_tls12(&mut c, &mut s);
        assert!(got.is_ok(), "{got:?}");
        assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    }

    fn handshake_tls12(c: &mut ClientConnection, s: &mut ServerConnection) -> Result<(), Error> {
        for _ in 0..20 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                s.read_tls(&mut buf.as_slice()).unwrap();
                s.process_new_packets()?;
            }
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                c.read_tls(&mut buf.as_slice()).unwrap();
                c.process_new_packets()?;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok(());
            }
        }
        Err(Error::General("handshake did not finish".into()))
    }

    fn stock() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    #[test]
    fn https_prefers_the_standard_hybrid_and_falls_back_to_classical() {
        // Both ends have it: the hybrid is negotiated.
        let got = handshake(&mut client(https_provider()), &mut server(https_provider()));
        assert_eq!(
            got,
            Ok((NamedGroup::X25519MLKEM768, NamedGroup::X25519MLKEM768))
        );
        // A stock server (ring, no hybrid): plain X25519, no extra round trip
        // is needed to get there, and the handshake completes.
        let got = handshake(&mut client(https_provider()), &mut server(stock()));
        assert_eq!(got, Ok((NamedGroup::X25519, NamedGroup::X25519)));
        // A stock client against a server that has the hybrid too.
        let got = handshake(&mut client(stock()), &mut server(https_provider()));
        assert_eq!(got, Ok((NamedGroup::X25519, NamedGroup::X25519)));
    }

    #[test]
    fn a_server_that_requires_the_hybrid_refuses_a_stock_client() {
        let mut only = rustls::crypto::ring::default_provider();
        only.kx_groups = vec![&X25519MLKEM768];
        let only = Arc::new(only);
        assert!(handshake(&mut client(stock()), &mut server(only.clone())).is_err());
        assert!(handshake(&mut client(https_provider()), &mut server(only)).is_ok());
    }

    #[test]
    fn p2p_sessions_need_the_private_group_on_both_ends() {
        let got = handshake(&mut client(p2p_provider()), &mut server(p2p_provider()));
        let group = NamedGroup::Unknown(P2P_GROUP_CODEPOINT);
        assert_eq!(got, Ok((group, group)));
        // A stock ring-only client, or one with only the standard hybrid,
        // gets a handshake failure from a device; so does a device
        // from a stock server: no fallback to a classical group.
        assert!(handshake(&mut client(stock()), &mut server(p2p_provider())).is_err());
        assert!(handshake(&mut client(https_provider()), &mut server(p2p_provider())).is_err());
        assert!(handshake(&mut client(p2p_provider()), &mut server(stock())).is_err());
        assert!(handshake(&mut client(p2p_provider()), &mut server(https_provider())).is_err());
    }

    /// The standard group against OpenSSL, which implements X25519MLKEM768
    /// independently: our client completes the handshake with it (so the
    /// share layout, the order of the two secrets and the key schedule all
    /// agree), and falls back when OpenSSL offers only X25519. Skipped, out
    /// loud, where no OpenSSL with the group is installed.
    #[test]
    fn interop_with_openssl_on_the_standard_group() {
        use std::io::{Read, Write};
        use std::process::{Command, Stdio};
        let have = Command::new("openssl")
            .args(["list", "-tls-groups"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("X25519MLKEM768"))
            .unwrap_or(false);
        if !have {
            eprintln!("SKIPPED: no openssl with X25519MLKEM768 on this machine");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let id = crate::p2p::quic::Identity::generate().unwrap();
        std::fs::write(dir.path().join("c.der"), &id.cert).unwrap();
        std::fs::write(dir.path().join("k.der"), &id.key).unwrap();
        for (groups, want) in [
            ("X25519MLKEM768", NamedGroup::X25519MLKEM768),
            ("X25519", NamedGroup::X25519),
        ] {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let mut srv = Command::new("openssl")
                .args(["s_server", "-accept", &port.to_string(), "-tls1_3", "-www"])
                .args([
                    "-certform",
                    "DER",
                    "-cert",
                    "c.der",
                    "-keyform",
                    "DER",
                    "-key",
                    "k.der",
                ])
                .args(["-groups", groups])
                .current_dir(dir.path())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut sock = None;
            for _ in 0..50 {
                if let Ok(s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                    sock = Some(s);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            let mut sock = sock.expect("openssl s_server did not start");
            let mut conn = client(https_provider());
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            tls.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
            let mut out = Vec::new();
            let _ = tls.read_to_end(&mut out);
            let got = conn.negotiated_key_exchange_group().unwrap().name();
            let _ = srv.kill();
            let _ = srv.wait();
            assert_eq!(got, want, "openssl offering {groups}");
            assert!(
                String::from_utf8_lossy(&out).contains("HTTP/1.0 200"),
                "openssl answered over {groups}: {:?}",
                String::from_utf8_lossy(&out[..out.len().min(100)])
            );
        }
    }
    /// Real-network check of [`https_provider`] against the public endpoints
    /// of common S3 providers and of Varsto's own hosts. Needs internet, so
    /// it is ignored by default; run with
    /// `cargo test -p varsto-core --lib pqkx::tests::real_endpoints -- --ignored --nocapture`.
    /// Only a TLS handshake and one unauthenticated `HEAD /` (any HTTP answer,
    /// also 403, proves the handshake); no credentials or user data are sent.
    /// Prints one line per host with the negotiated group; fails if a
    /// handshake fails. Extra hosts: `VARSTO_TLS_HOSTS=a.example,b.example`.
    /// Cloudflare R2 is not in the default list: it aborts the handshake for an
    /// account id that does not exist (OpenSSL too), so a probe needs a real
    /// `<account>.r2.cloudflarestorage.com` host passed through that variable.
    #[test]
    #[ignore = "needs internet"]
    fn real_endpoints() {
        use std::io::{Read, Write};
        let mut hosts: Vec<String> = [
            "s3.amazonaws.com",
            "s3.eu-north-1.amazonaws.com",
            "s3.us-west-004.backblazeb2.com",
            "s3.wasabisys.com",
            "s3.fr-par.scw.cloud",
            "fsn1.your-objectstorage.com",
            "fra1.digitaloceanspaces.com",
            "play.min.io",
            "github.com",
            "varsto.net",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if let Ok(extra) = std::env::var("VARSTO_TLS_HOSTS") {
            hosts.extend(extra.split(',').filter(|h| !h.is_empty()).map(String::from));
        }
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let cfg = Arc::new(
            ClientConfig::builder_with_provider(https_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let mut failed = Vec::new();
        for host in &hosts {
            let res = (|| -> Result<(NamedGroup, String), String> {
                use std::net::ToSocketAddrs;
                let addr = (host.as_str(), 443)
                    .to_socket_addrs()
                    .map_err(|e| format!("dns: {e}"))?
                    .next()
                    .ok_or("dns: no address")?;
                let mut sock =
                    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(15))
                        .map_err(|e| format!("connect: {e}"))?;
                let t = Some(std::time::Duration::from_secs(15));
                sock.set_read_timeout(t).unwrap();
                sock.set_write_timeout(t).unwrap();
                let mut conn = ClientConnection::new(cfg.clone(), host.clone().try_into().unwrap())
                    .map_err(|e| e.to_string())?;
                let mut tls = rustls::Stream::new(&mut conn, &mut sock);
                tls.write_all(
                    format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .map_err(|e| format!("tls: {e}"))?;
                let mut head = [0u8; 64];
                let n = tls.read(&mut head).unwrap_or(0);
                let status = String::from_utf8_lossy(&head[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let g = conn
                    .negotiated_key_exchange_group()
                    .ok_or("no group negotiated")?
                    .name();
                Ok((g, status))
            })();
            match res {
                Ok((g, status)) => println!("{host}: OK group={g:?} http=\"{status}\""),
                Err(e) => {
                    println!("{host}: FAIL {e}");
                    failed.push(host.clone());
                }
            }
        }
        assert!(failed.is_empty(), "handshake failed: {failed:?}");
    }
}
