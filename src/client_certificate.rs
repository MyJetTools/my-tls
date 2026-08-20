use p12_keystore::{KeyStore, Pkcs12ImportPolicy};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

pub struct ClientCertificate {
    pub private_key: PrivateKeyDer<'static>,
    pub cert_chain: Vec<CertificateDer<'static>>,
}

impl ClientCertificate {
    pub async fn from_pks12_file(filename: &str, password: &str) -> Self {
        let filename = rust_extensions::file_utils::format_path(filename);
        let content = tokio::fs::read(filename.as_str()).await.unwrap();
        Self::from_pkcs12(&content, password)
    }

    pub fn from_pkcs12(src: &[u8], password: &str) -> Self {
        Self::parse_pkcs12(src, password).unwrap()
    }

    pub async fn load_pks12_from_file(file_name: &str, password: &str) -> Result<Self, String> {
        let file_name = rust_extensions::file_utils::format_path(file_name);
        let content = tokio::fs::read(file_name.as_str())
            .await
            .map_err(|itm| format!("Can not load file {}: Err:{:?}", file_name.as_str(), itm))?;
        Self::parse_pkcs12(&content, password)
    }

    /// Parses a PKCS#12/PFX blob into a private key and its certificate chain.
    ///
    /// Uses the pure-Rust [`p12_keystore`] parser, so this works on every
    /// platform and needs no C toolchain or system OpenSSL.
    ///
    /// [`Pkcs12ImportPolicy::Relaxed`] is used deliberately: a private key with
    /// no matching certificate still yields a `ClientCertificate` with an empty
    /// chain, which is what the previous OpenSSL-based implementation did.
    fn parse_pkcs12(src: &[u8], password: &str) -> Result<Self, String> {
        let key_store = KeyStore::from_pkcs12(src, password, Pkcs12ImportPolicy::Relaxed)
            .map_err(|err| format!("Can not parse pkcs12 content: Err:{:?}", err))?;

        let (_, key_chain) = key_store
            .private_key_chain()
            .ok_or("Pkcs12 content has no private key")?;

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

    pub fn clone(&self) -> Self {
        Self {
            private_key: self.private_key.clone_key(),
            cert_chain: self.cert_chain.clone(),
        }
    }

    pub fn get_certified_key(&self) -> tokio_rustls::rustls::sign::CertifiedKey {
        crate::ssl::calc_cert_key(&self.private_key, self.cert_chain.clone()).unwrap()
    }
}
