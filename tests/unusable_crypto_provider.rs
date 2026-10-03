//! The process-wide provider is one rustls can not build a client config with: it has
//! no cipher suites. `ClientConfig::builder()` unwraps exactly that, so my-tls builds
//! the config with the provider it checked and reports what rustls refuses.
//!
//! A provider is installed once per process, so this is a test binary of its own, and
//! every test installs it before it calls my-tls: my-tls installs its own provider
//! otherwise, and the first one installed stays.
use std::sync::Arc;

use my_tls::tokio_rustls::rustls::{
    self,
    crypto::{
        CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, WebPkiSupportedAlgorithms,
    },
    pki_types::PrivateKeyDer,
    sign::SigningKey,
};
use my_tls::MyTlsError;

#[derive(Debug)]
struct NoRandom;

impl SecureRandom for NoRandom {
    fn fill(&self, _: &mut [u8]) -> Result<(), GetRandomFailed> {
        Err(GetRandomFailed)
    }
}

#[derive(Debug)]
struct NoKeys;

impl KeyProvider for NoKeys {
    fn load_private_key(
        &self,
        _: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        Err(rustls::Error::General(
            "this provider loads no keys".to_string(),
        ))
    }
}

fn install_a_provider_without_cipher_suites() {
    let _ = CryptoProvider {
        cipher_suites: vec![],
        kx_groups: vec![],
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: &[],
            mapping: &[],
        },
        secure_random: &NoRandom,
        key_provider: &NoKeys,
    }
    .install_default();
}

fn assert_refused_by_rustls(err: MyTlsError) {
    assert!(
        matches!(err, MyTlsError::RustTlsError(rustls::Error::General(_))),
        "{:?}",
        err
    );
}

#[test]
fn a_client_config() {
    install_a_provider_without_cipher_suites();

    assert_refused_by_rustls(my_tls::create_tls_client_config(&None).unwrap_err());
}

#[cfg(feature = "dangerous-tls")]
#[test]
fn a_client_config_that_accepts_any_certificate() {
    install_a_provider_without_cipher_suites();

    assert_refused_by_rustls(my_tls::create_tls_client_config_ex(&None, true).unwrap_err());
}
