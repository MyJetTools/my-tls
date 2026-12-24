use p12_keystore::{KeyStore, Pkcs12ImportPolicy};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::MyTlsError;

pub struct ClientCertificate {
    pub private_key: PrivateKeyDer<'static>,
    pub cert_chain: Vec<CertificateDer<'static>>,
}

impl ClientCertificate {
    pub async fn from_pks12_file(file_name: &str, password: &str) -> Result<Self, MyTlsError> {
        let file_name = rust_extensions::file_utils::format_path(file_name);
        let content = tokio::fs::read(file_name.as_str()).await.map_err(|err| {
            MyTlsError::CanNotReadFile {
                file_name: file_name.to_string(),
                err,
            }
        })?;
        Self::from_pkcs12(&content, password)
    }

    /// Parses a PKCS#12/PFX blob into a private key and its certificate chain.
    ///
    /// Uses the pure-Rust [`p12_keystore`] parser, so this works on every
    /// platform and needs no C toolchain or system OpenSSL.
    ///
    /// [`Pkcs12ImportPolicy::Relaxed`] is used deliberately: a private key with
    /// no matching certificate still yields a `ClientCertificate` with an empty
    /// chain, which is what the previous OpenSSL-based implementation did.
    pub fn from_pkcs12(src: &[u8], password: &str) -> Result<Self, MyTlsError> {
        let key_store = KeyStore::from_pkcs12(src, password, Pkcs12ImportPolicy::Relaxed)?;

        let Some((_, key_chain)) = key_store.private_key_chain() else {
            return Err(MyTlsError::NoPrivateKey);
        };

        // `p12_keystore` returns the chain end-entity first, followed by its
        // issuers - the order rustls expects.
        let cert_chain = key_chain
            .certs()
            .iter()
            .map(|itm| CertificateDer::from(itm.as_der().to_vec()))
            .collect();

        Ok(Self {
            private_key: PrivateKeyDer::Pkcs8(key_chain.key().as_der().to_vec().into()),
            cert_chain,
        })
    }

    pub fn get_certified_key(
        &self,
    ) -> Result<tokio_rustls::rustls::sign::CertifiedKey, MyTlsError> {
        crate::ssl::calc_cert_key(&self.private_key, self.cert_chain.clone())
    }
}

/// Not derived: rustls makes copying a private key an explicit `clone_key`.
impl Clone for ClientCertificate {
    fn clone(&self) -> Self {
        Self {
            private_key: self.private_key.clone_key(),
            cert_chain: self.cert_chain.clone(),
        }
    }
}
