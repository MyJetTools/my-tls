use std::net::IpAddr;

use rust_extensions::date_time::DateTimeAsMicroseconds;
use rustls_pki_types::{
    pem::{Error as PemParserError, PemObject},
    CertificateDer, PrivateKeyDer,
};
use tokio_rustls::rustls::{Error as RustlsError, InconsistentKeys};
use x509_parser::prelude::{GeneralName, X509Certificate};

use crate::MyTlsError;

#[derive(Debug, Clone)]
pub struct CertificateInfo {
    /// What the certificate is issued to: its CN or, when it has none, the first DNS name
    /// or IP address it is valid for. Nothing of its issuers is here.
    pub cn: String,
    /// The earliest expiration in the whole chain, the issuers included.
    pub expires: DateTimeAsMicroseconds,
}

#[derive(Clone, Debug)]
pub struct SslCertificate(tokio_rustls::rustls::sign::CertifiedKey);

impl SslCertificate {
    pub fn new(private_key: Vec<u8>, certificates_content: Vec<u8>) -> Result<Self, MyTlsError> {
        let private_key = load_private_key(private_key)?;

        let certs = load_certs(certificates_content)?;

        // A file with no certificate in it is a broken setting, and there would be
        // nothing for `get_cert_info` to read.
        if certs.is_empty() {
            return Err(MyTlsError::NoCertificate);
        }

        let cert_key = crate::ssl::calc_cert_key(&private_key, certs)?;

        // rustls does not compare them here. Only a mismatch it is sure of counts: the
        // provider may be unable to tell the public half of the key.
        if let Err(RustlsError::InconsistentKeys(InconsistentKeys::KeyMismatch)) =
            cert_key.keys_match()
        {
            return Err(MyTlsError::KeyMismatch);
        }

        let result = SslCertificate(cert_key);

        Ok(result)
    }

    pub fn get_cert_info(&self) -> Result<CertificateInfo, MyTlsError> {
        use x509_parser::prelude::FromDer;

        let mut cn = None;
        let mut expires = None;

        for (index, cert_der) in self.0.cert.iter().enumerate() {
            let (_, cert) = X509Certificate::from_der(cert_der)?;

            // The certificate itself is the first one, the rest are its issuers.
            if index == 0 {
                cn = get_name(&cert);
            }

            let expires_from_cer = cert.validity().not_after.to_datetime().unix_timestamp();
            match expires {
                Some(expires_value) => {
                    if expires_from_cer < expires_value {
                        expires = Some(expires_from_cer);
                    }
                }
                None => {
                    expires = Some(expires_from_cer);
                }
            }
        }

        // `new` refuses a file without certificates, so there is always one to expire.
        let Some(expires) = expires else {
            return Err(MyTlsError::NoCertificate);
        };

        let result = CertificateInfo {
            cn: cn.unwrap_or_else(|| "Unknown".to_string()),
            expires: crate::from_unix_seconds(expires),
        };

        Ok(result)
    }

    pub fn get_certified_key(&self) -> &tokio_rustls::rustls::sign::CertifiedKey {
        &self.0
    }
}

/// See [`CertificateInfo::cn`].
fn get_name(cert: &X509Certificate<'_>) -> Option<String> {
    let mut common_names = cert.subject().iter_common_name();

    if let Some(cn) = common_names.find_map(|cn| cn.as_str().ok()) {
        return Some(cn.to_string());
    }

    let san = cert.subject_alternative_name().ok()??;

    san.value.general_names.iter().find_map(|name| match name {
        GeneralName::DNSName(name) => Some(name.to_string()),
        GeneralName::IPAddress(ip) => {
            let v4 = <[u8; 4]>::try_from(*ip).map(IpAddr::from);
            let ip = v4.or_else(|_| <[u8; 16]>::try_from(*ip).map(IpAddr::from));
            Some(ip.ok()?.to_string())
        }
        _ => None,
    })
}

/// The first private key of the PEM text. A broken block before it is an error.
///
/// The PEM parser quotes the line it stumbles on, and the line of a key that lost its
/// line breaks is the key - so its error goes out as a [`crate::PemError`], which says
/// what is wrong without the line.
pub fn load_private_key(src: Vec<u8>) -> Result<PrivateKeyDer<'static>, MyTlsError> {
    match PrivateKeyDer::from_pem_slice(&src) {
        Ok(key) => Ok(key),
        Err(_) if has_encrypted_key(&src) => Err(MyTlsError::EncryptedPrivateKey),
        Err(PemParserError::NoItemsFound) => Err(MyTlsError::NoPrivateKey),
        Err(err) => Err(err.into()),
    }
}

/// PKCS#8 has a block of its own for an encrypted key. The older formats keep theirs and
/// add headers to it, which the PEM parser takes for broken base64.
fn has_encrypted_key(src: &[u8]) -> bool {
    const PKCS8: &[u8] = b"-----BEGIN ENCRYPTED PRIVATE KEY-----";
    const OLDER_FORMATS: &[u8] = b"Proc-Type: 4,ENCRYPTED";

    [PKCS8, OLDER_FORMATS]
        .iter()
        .any(|marker| src.windows(marker.len()).any(|window| window == *marker))
}

/// Every certificate of the PEM text; none is not an error here. The text may hold the
/// key as well, so a broken block is reported the way `load_private_key` reports it.
pub fn load_certs(src: Vec<u8>) -> Result<Vec<CertificateDer<'static>>, MyTlsError> {
    let certs = CertificateDer::pem_slice_iter(&src).collect::<Result<Vec<_>, _>>()?;
    Ok(certs)
}
