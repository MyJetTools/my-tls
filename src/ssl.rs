use std::sync::Arc;

use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{crypto::CryptoProvider, sign::SigningKey, Error};

const NO_CRYPTO_PROVIDER: &str = "No rustls CryptoProvider is installed for this process. Enable either the 'with-ring-crypto-providers' or the 'with-rust-crypto-providers' feature of the my-tls crate, or call CryptoProvider::install_default() yourself before using my-tls";

/// Parses a private key with whatever [`CryptoProvider`] is installed for the
/// process.
///
/// This deliberately does not name a backend (`ring`, `aws_lc_rs`, …): it goes
/// through [`CryptoProvider::key_provider`], so the crate works with whichever
/// provider the application installed. With `with-ring-crypto-providers` or
/// `with-rust-crypto-providers` my-tls installs one itself; with neither, the
/// choice — and the responsibility to install one — belongs to the consumer.
pub fn load_signing_key(
    private_key: &PrivateKeyDer<'static>,
) -> Result<Arc<dyn SigningKey>, Error> {
    #[cfg(any(
        feature = "with-ring-crypto-providers",
        feature = "with-rust-crypto-providers"
    ))]
    crate::install_default_crypto_providers();

    let provider = CryptoProvider::get_default()
        .ok_or_else(|| Error::General(NO_CRYPTO_PROVIDER.to_string()))?;

    provider
        .key_provider
        .load_private_key(private_key.clone_key())
}

pub fn calc_cert_key(
    private_key: &PrivateKeyDer<'static>,
    certificates: Vec<CertificateDer<'static>>,
) -> Result<tokio_rustls::rustls::sign::CertifiedKey, tokio_rustls::rustls::Error> {
    let private_key = load_signing_key(private_key)?;
    Ok(tokio_rustls::rustls::sign::CertifiedKey::new(
        certificates.clone(),
        private_key,
    ))
}
