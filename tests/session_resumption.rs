//! `create_tls_client_config_ex` builds a config anew only for a client certificate. The
//! rest of them are clones that share their TLS sessions, so a connection to a server the
//! process has been connected to resumes one - but never one it must not have.
//!
//! The sessions are kept per process and by the name of the server, and the tests run side
//! by side: every one of them has a name of its own.
#![cfg(all(
    any(
        feature = "with-ring-crypto-providers",
        feature = "with-rust-crypto-providers"
    ),
    feature = "dangerous-tls"
))]
mod common;

use std::sync::Arc;

use my_tls::tokio_rustls::rustls::{
    crypto::CryptoProvider, pki_types::ServerName, CertificateError, ClientConfig, Error,
    HandshakeKind, ServerConfig,
};
use my_tls::tokio_rustls::{TlsAcceptor, TlsConnector};
use my_tls::{create_tls_client_config, create_tls_client_config_ex, ClientCertificate};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A server with a certificate nobody trusts. It is the one that remembers the sessions
/// the client comes back with, so it has to be the same for all connections of a test.
struct Server {
    name: &'static str,
    acceptor: TlsAcceptor,
}

impl Server {
    fn new(name: &'static str) -> Self {
        let generated = my_tls::self_signed_cert::generate(name).unwrap();
        let provider = CryptoProvider::get_default().unwrap().clone();

        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![generated.certificate], generated.private_key)
            .unwrap();

        Self {
            name,
            acceptor: TlsAcceptor::from(Arc::new(config)),
        }
    }

    async fn connect(&self, config: ClientConfig) -> std::io::Result<HandshakeKind> {
        let (client, server) = tokio::io::duplex(64 * 1024);

        let acceptor = self.acceptor.clone();
        tokio::spawn(async move {
            if let Ok(mut stream) = acceptor.accept(server).await {
                let _ = stream.write_all(b"!").await;
                let _ = stream.read(&mut [0]).await;
            }
        });

        let mut stream = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(self.name).unwrap(), client)
            .await?;

        // The session comes ahead of the first byte: once that is read, both are here.
        stream.read_exact(&mut [0]).await?;

        Ok(stream.get_ref().1.handshake_kind().unwrap())
    }
}

#[tokio::test]
async fn the_next_connection_resumes_a_session() {
    let server = Server::new("next.my-tls-test");

    let first = create_tls_client_config_ex(&None, true).unwrap();
    assert_eq!(server.connect(first).await.unwrap(), HandshakeKind::Full);

    let next = create_tls_client_config_ex(&None, true).unwrap();
    assert_eq!(server.connect(next).await.unwrap(), HandshakeKind::Resumed);

    // What callers do to the config they get is theirs, and the sessions are still shared.
    let mut h2 = create_tls_client_config_ex(&None, true).unwrap();
    h2.alpn_protocols = vec![b"h2".to_vec()];
    assert_eq!(server.connect(h2).await.unwrap(), HandshakeKind::Resumed);

    let after_h2 = create_tls_client_config_ex(&None, true).unwrap();
    assert!(after_h2.alpn_protocols.is_empty());
}

/// A connection that accepts any certificate leaves a session behind. A connection that
/// verifies the server must not get in with it.
#[tokio::test]
async fn a_verifying_connection_does_not_resume_an_unverified_session() {
    let server = Server::new("unverified.my-tls-test");

    let accepting_any = create_tls_client_config_ex(&None, true).unwrap();
    server.connect(accepting_any).await.unwrap();

    let verifying = create_tls_client_config(&None).unwrap();
    let err = server.connect(verifying).await.unwrap_err();

    let err = err.get_ref().and_then(|err| err.downcast_ref::<Error>());
    assert_eq!(
        err,
        Some(&Error::InvalidCertificate(CertificateError::UnknownIssuer))
    );
}

/// A resumed session is the one of whoever started it, and a client certificate is not
/// even sent in it.
#[tokio::test]
async fn a_client_certificate_never_goes_into_a_session_of_others() {
    let server = Server::new("client-certificate.my-tls-test");

    let anonymous = create_tls_client_config_ex(&None, true).unwrap();
    server.connect(anonymous).await.unwrap();

    let certificate = ClientCertificate::from_pkcs12(common::P12, common::P12_PASSWORD).unwrap();
    let certificate = Some(certificate);

    for _ in 0..2 {
        let config = create_tls_client_config_ex(&certificate, true).unwrap();
        assert_eq!(server.connect(config).await.unwrap(), HandshakeKind::Full);
    }
}
