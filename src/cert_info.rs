use rust_extensions::date_time::DateTimeAsMicroseconds;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::MyTlsError;

#[derive(Debug, Clone)]
pub struct CertificateInfo {
    pub cn: String,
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

        let result = SslCertificate(cert_key);

        Ok(result)
    }

    pub fn get_cert_info(&self) -> Result<CertificateInfo, MyTlsError> {
        use x509_parser::prelude::FromDer;
        use x509_parser::prelude::X509Certificate;

        let mut found_cn = None;
        let mut expires = None;

        for cert_der in self.0.cert.iter() {
            let (_, cert) = X509Certificate::from_der(cert_der)?;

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

            for attr in cert.subject().iter_attributes() {
                // OID for Common Name
                if let Ok(cn) = attr.as_str() {
                    let value = match &found_cn {
                        Some(found_cn) => {
                            format!("{};{}", found_cn, cn)
                        }
                        None => cn.to_string(),
                    };

                    found_cn = Some(value);
                }
            }
        }

        // `new` refuses a file without certificates, so there is always one to expire.
        let Some(expires) = expires else {
            return Err(MyTlsError::NoCertificate);
        };

        let result = CertificateInfo {
            cn: found_cn.unwrap_or_else(|| "Unknown".to_string()),
            expires: DateTimeAsMicroseconds::from(expires),
        };

        Ok(result)
    }

    pub fn get_certified_key(&self) -> &tokio_rustls::rustls::sign::CertifiedKey {
        &self.0
    }
}

// Load private key from file.
//
// The first private key of the PEM text, the way `rustls_pemfile::private_key` finds
// it. That one reports what it stumbles on as an `io::Error` quoting the line, and the
// line of a key that lost its line breaks is the key; `read_one_from_slice` runs the
// same parser and says what is wrong without the line.
pub fn load_private_key(src: Vec<u8>) -> Result<PrivateKeyDer<'static>, MyTlsError> {
    let mut rest = src.as_slice();

    while let Some((item, remainder)) = rustls_pemfile::read_one_from_slice(rest)? {
        match item {
            rustls_pemfile::Item::Pkcs1Key(key) => return Ok(key.into()),
            rustls_pemfile::Item::Pkcs8Key(key) => return Ok(key.into()),
            rustls_pemfile::Item::Sec1Key(key) => return Ok(key.into()),
            _ => rest = remainder,
        }
    }

    Err(MyTlsError::NoPrivateKey)
}

// Every certificate of the PEM text, the way `rustls_pemfile::certs` finds them - read
// the way `load_private_key` reads, since the text may hold the key as well.
pub fn load_certs(src: Vec<u8>) -> Result<Vec<CertificateDer<'static>>, MyTlsError> {
    let mut result = Vec::new();

    let mut rest = src.as_slice();

    while let Some((item, remainder)) = rustls_pemfile::read_one_from_slice(rest)? {
        if let rustls_pemfile::Item::X509Certificate(cert) = item {
            result.push(cert);
        }

        rest = remainder;
    }

    Ok(result)
}
