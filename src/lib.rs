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
// features - ring's own, or our pure-Rust p384 signer.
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
/// that a service reads from its settings. What can not be trusted in it is an error, not
/// a certificate left out: text with no certificate in it, and a block that is cut short,
/// is not PEM or is not X.509.
pub fn get_trusted_certs(
    other_certs: Option<&[u8]>,
) -> Result<tokio_rustls::rustls::RootCertStore, MyTlsError> {
    let mut root_cert_store = tokio_rustls::rustls::RootCertStore::clone(&ROOT_CERT_STORE);

    if let Some(other_certs) = other_certs {
        let blocks: Vec<_> = CertificatesIterator::new(other_certs).collect();

        if blocks.len() < count_opened_blocks(other_certs, BEGIN_CERTIFICATE_MARKER) {
            return Err(PemError::MissingEndLine.into());
        }

        if blocks.is_empty() {
            return Err(MyTlsError::NoCertificate);
        }

        for (from, to) in blocks {
            let cert = pem_to_der(&other_certs[from..to])?;

            // rustls would refuse it as well, but as an "invalid peer certificate".
            x509_parser::parse_x509_certificate(&cert)?;

            root_cert_store.add(cert)?;
        }
    }

    Ok(root_cert_store)
}

/// X.509 times are unix seconds. Not `DateTimeAsMicroseconds::from(i64)`: it guesses the
/// unit by the magnitude, and seconds past the year 2120 are milliseconds to it.
pub(crate) fn from_unix_seconds(
    seconds: i64,
) -> rust_extensions::date_time::DateTimeAsMicroseconds {
    rust_extensions::date_time::DateTimeAsMicroseconds::new(seconds * 1_000_000)
}
