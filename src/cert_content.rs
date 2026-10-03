use std::sync::Arc;

use tokio_rustls::rustls::pki_types::CertificateDer;

use crate::{CertificatesIterator, MyTlsError, ALL_CERTIFICATES};

lazy_static::lazy_static! {
    pub static ref ROOT_CERT_STORE: Arc<tokio_rustls::rustls::RootCertStore> = {

        let mut root_cert_store = tokio_rustls::rustls::RootCertStore::empty();

        root_cert_store.add_parsable_certificates(bundled_certificates());

        Arc::new(root_cert_store)

    };
}

/// The certificates of the bundle [`ALL_CERTIFICATES`] holds. It is a part of the
/// crate, not of its input, and every block of it decodes - the tests check that - so
/// a block that would not is skipped, the way `add_parsable_certificates` skips the
/// ones that are not X.509, rather than turned into an error nobody could act on.
pub(crate) fn bundled_certificates() -> impl Iterator<Item = CertificateDer<'static>> {
    CertificatesIterator::new(ALL_CERTIFICATES)
        .filter_map(|(from, to)| ALL_CERTIFICATES.get(from..to))
        .filter_map(|pem| pem_to_der(pem).ok())
}

pub fn pem_to_der<'s>(pem_data: &'s [u8]) -> Result<CertificateDer<'s>, MyTlsError> {
    // Parse the PEM file
    let pem = pem::parse(pem_data)?;

    Ok(pem.contents().to_vec().into())
}

/*
fn split_certificates() -> Vec<&'static [u8]> {
    let iterator = SliceIterator::new(ALL_CERTIFICATES);


    let mut iterator = std::str::from_utf8(ALL_CERTIFICATES)
        .unwrap()
        .split("\n")
        .into_iter();


    while let Some(itm) = iterator.next() {
        if itm == "-----BEGIN CERTIFICATE-----" {
            cert = Some(Vec::new());
            cert.as_mut().unwrap().extend_from_slice(itm.as_bytes());
            cert.as_mut().unwrap().push(b'\n');
            continue;
        } else if itm == "-----END CERTIFICATE-----" {
            cert.as_mut().unwrap().extend_from_slice(itm.as_bytes());
            cert.as_mut().unwrap().push(b'\n');

            if let Some(cert_to_add) = cert.take() {
                result.push(cert_to_add);
            }
            continue;
        }

        if let Some(cert) = cert.as_mut() {
            cert.extend_from_slice(itm.as_bytes());
            cert.push(b'\n');
        }
    }

    result

}


     */

#[cfg(test)]
mod tests {
    use crate::{CertificatesIterator, ALL_CERTIFICATES};

    #[test]
    fn test_loading_certs() {
        let certificates_iterator = CertificatesIterator::new(ALL_CERTIFICATES);

        for cert in certificates_iterator {
            super::pem_to_der(&ALL_CERTIFICATES[cert.0..cert.1]).unwrap();
        }
    }
}
