mod error;
pub use error::*;
mod client_certificate;

pub use client_certificate::*;
mod cert_content;
pub use cert_content::*;
mod certs_iterator;
pub use certs_iterator::*;

pub mod ssl;

// Certificate generation needs a crypto backend, so it lives behind the provider
// features - ring's own, or our pure-Rust p256 signer.
#[cfg(any(
    feature = "with-ring-crypto-providers",
    feature = "with-rust-crypto-providers"
))]
pub mod self_signed_cert;

pub mod crl;

pub extern crate tokio_rustls;

mod create_tls_client_config;
pub use create_tls_client_config::*;

#[cfg(any(
    feature = "with-ring-crypto-providers",
    feature = "with-rust-crypto-providers"
))]
mod install_default_crypto_providers;
#[cfg(any(
    feature = "with-ring-crypto-providers",
    feature = "with-rust-crypto-providers"
))]
pub use install_default_crypto_providers::*;
pub mod cert_info;

/// The bundled root certificates, plus the certificates of `other_certs` - PEM text
/// that a service reads from its settings, so a block of it that is not PEM is an error.
pub fn get_trusted_certs(
    other_certs: Option<&[u8]>,
) -> Result<tokio_rustls::rustls::RootCertStore, MyTlsError> {
    let mut root_cert_store = tokio_rustls::rustls::RootCertStore::empty();

    root_cert_store.add_parsable_certificates(bundled_certificates());

    if let Some(other_certs) = other_certs {
        let other_certs = CertificatesIterator::new(other_certs)
            .filter_map(|(from, to)| other_certs.get(from..to))
            .map(pem_to_der)
            .collect::<Result<Vec<_>, _>>()?;

        root_cert_store.add_parsable_certificates(other_certs);
    }

    Ok(root_cert_store)
}
