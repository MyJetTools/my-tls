use std::sync::Arc;

use tokio_rustls::rustls::{pki_types::CertificateDer, RootCertStore};

use crate::MyTlsError;

lazy_static::lazy_static! {
    /// Mozilla's root certificates, the ones of the `webpki-roots` crate.
    pub static ref ROOT_CERT_STORE: Arc<RootCertStore> =
        Arc::new(webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect());
}

pub fn pem_to_der<'s>(pem_data: &'s [u8]) -> Result<CertificateDer<'s>, MyTlsError> {
    // Parse the PEM file
    let pem = pem::parse(pem_data)?;

    Ok(pem.contents().to_vec().into())
}

/// How many blocks of a PEM text are opened by a line that starts with `begin`. Both
/// parsers of several blocks take one with no END line for the end of the text, so fewer
/// blocks than this means that something in the text was cut short.
pub(crate) fn count_opened_blocks(src: &[u8], begin: &[u8]) -> usize {
    src.windows(begin.len())
        .filter(|window| *window == begin)
        .count()
}
