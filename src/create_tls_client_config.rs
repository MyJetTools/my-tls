use std::sync::{Arc, OnceLock};

use tokio_rustls::rustls::{
    client::{ResolvesClientCert, WantsClientCert},
    crypto::CryptoProvider,
    ClientConfig, ConfigBuilder,
};

use crate::{ClientCertificate, MyTlsError};

/// Builds a [`ClientConfig`] with full server-certificate verification against
/// the bundled root CA store.
///
/// This is the safe default. To opt into accepting invalid/untrusted server
/// certificates use [`create_tls_client_config_ex`].
pub fn create_tls_client_config(
    client_certificate: &Option<ClientCertificate>,
) -> Result<ClientConfig, MyTlsError> {
    create_tls_client_config_ex(client_certificate, false)
}

/// Extended version of [`create_tls_client_config`] that can optionally disable
/// server-certificate verification.
///
/// # Security
///
/// Passing `accept_invalid_certificate == true` makes the resulting client
/// accept **any** server certificate — including self-signed, expired, revoked
/// and hostname-mismatched certificates. This completely defeats the security
/// guarantees of TLS and must only ever be used for local development or
/// testing against endpoints you fully control.
///
/// The dangerous path is additionally guarded behind the `dangerous-tls` cargo
/// feature. If that feature is not enabled, passing `true` returns an error
/// rather than silently downgrading security.
///
/// When `accept_invalid_certificate == false` (the default) the behaviour is
/// identical to [`create_tls_client_config`] — full verification against the
/// bundled root CA store.
///
/// # TLS sessions
///
/// Without a client certificate the config is a clone of one that is built once per
/// process, and the clones share their TLS sessions: the next connection to the same
/// server resumes one instead of making a full handshake. A config with a client
/// certificate is always a new one, with no sessions in it.
pub fn create_tls_client_config_ex(
    client_certificate: &Option<ClientCertificate>,
    accept_invalid_certificate: bool,
) -> Result<ClientConfig, MyTlsError> {
    let Some(client_cert) = client_certificate else {
        return shared_client_config(accept_invalid_certificate);
    };

    let config_builder = create_config_builder(accept_invalid_certificate)?;

    let certified_key = client_cert.get_certified_key()?;

    let mut config = config_builder.with_client_auth_cert(
        client_cert.cert_chain.clone(),
        client_cert.private_key.clone_key(),
    )?;

    config.client_auth_cert_resolver = Arc::new(MyClientCertResolver(Arc::new(certified_key)));

    Ok(config)
}

/// The config with no client certificate. The one that verifies the server and the one
/// that does not are kept apart, and so are their sessions.
fn shared_client_config(accept_invalid_certificate: bool) -> Result<ClientConfig, MyTlsError> {
    static VERIFYING: OnceLock<ClientConfig> = OnceLock::new();
    static ACCEPTING_ANY: OnceLock<ClientConfig> = OnceLock::new();

    let shared = if accept_invalid_certificate {
        &ACCEPTING_ANY
    } else {
        &VERIFYING
    };

    if let Some(config) = shared.get() {
        return Ok(config.clone());
    }

    // Not inside of `get_or_init`: it can fail, and then the next call has to try again -
    // the application may install its provider in between.
    let config = create_config_builder(accept_invalid_certificate)?.with_no_client_auth();

    Ok(shared.get_or_init(|| config).clone())
}

fn create_config_builder(
    accept_invalid_certificate: bool,
) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>, MyTlsError> {
    #[cfg(any(
        feature = "with-ring-crypto-providers",
        feature = "with-rust-crypto-providers"
    ))]
    crate::install_default_crypto_providers();

    // `ClientConfig::builder()` panics when no provider is installed and rustls
    // cannot pick one from crate features — which is exactly the situation
    // when neither provider feature is on — and it unwraps the check that the
    // provider can serve the default protocol versions. So the provider is taken
    // here, and that check is the `?` of `with_safe_default_protocol_versions`.
    let provider = CryptoProvider::get_default().ok_or(MyTlsError::NoCryptoProvider)?;

    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;

    if accept_invalid_certificate {
        #[cfg(feature = "dangerous-tls")]
        {
            Ok(builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(danger::AcceptAnyServerCert::new(
                    provider.clone(),
                ))))
        }
        #[cfg(not(feature = "dangerous-tls"))]
        {
            Err(MyTlsError::DangerousTlsIsNotEnabled)
        }
    } else {
        Ok(builder.with_root_certificates(crate::ROOT_CERT_STORE.clone()))
    }
}

/// With neither provider feature my-tls installs nothing, so a build that also
/// never installs a provider itself must get a clear error — not the panic that
/// `ClientConfig::builder()` would raise on its own.
#[cfg(all(
    test,
    not(any(
        feature = "with-ring-crypto-providers",
        feature = "with-rust-crypto-providers"
    ))
))]
mod tests {
    #[test]
    fn errors_instead_of_panicking_without_a_provider() {
        let err = super::create_tls_client_config(&None).unwrap_err();

        match err {
            crate::MyTlsError::NoCryptoProvider => {
                let msg = err.to_string();
                assert!(
                    msg.contains("No rustls CryptoProvider is installed"),
                    "{}",
                    msg
                )
            }
            other => panic!("unexpected error: {:?}", other),
        }
    }
}

/// With either provider feature my-tls installs a provider itself, so building a
/// config must succeed without the caller doing anything.
#[cfg(all(
    test,
    any(
        feature = "with-ring-crypto-providers",
        feature = "with-rust-crypto-providers"
    )
))]
mod tests_with_provider {
    #[test]
    fn builds_a_client_config_with_the_bundled_provider() {
        super::create_tls_client_config(&None).unwrap();
    }
}

#[derive(Debug)]
pub struct MyClientCertResolver(Arc<crate::tokio_rustls::rustls::sign::CertifiedKey>);

impl ResolvesClientCert for MyClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[crate::tokio_rustls::rustls::SignatureScheme],
    ) -> Option<Arc<crate::tokio_rustls::rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Dangerous server-certificate verifier that accepts anything.
///
/// Compiled only when the `dangerous-tls` feature is enabled so that the safe
/// default build never links this code path in.
#[cfg(feature = "dangerous-tls")]
mod danger {
    use std::sync::Arc;

    use tokio_rustls::rustls::{
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::CryptoProvider,
        pki_types::{CertificateDer, ServerName, UnixTime},
        DigitallySignedStruct, Error, SignatureScheme,
    };

    /// A [`ServerCertVerifier`] that unconditionally accepts every certificate
    /// and every handshake signature. See [`super::create_tls_client_config_ex`]
    /// for the security implications.
    #[derive(Debug)]
    pub struct AcceptAnyServerCert {
        provider: Arc<CryptoProvider>,
    }

    impl AcceptAnyServerCert {
        /// `provider` is the one the config is built with, so the schemes this
        /// verifier offers are the ones that config can verify.
        pub fn new(provider: Arc<CryptoProvider>) -> Self {
            Self { provider }
        }
    }

    impl ServerCertVerifier for AcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}
