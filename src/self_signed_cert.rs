use rust_extensions::StrOrString;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

pub struct SslCertificate {
    pub certified_key: tokio_rustls::rustls::sign::CertifiedKey,
    pub private_key: PrivateKeyDer<'static>,
    pub certificate: CertificateDer<'static>,
}

pub fn generate<'s>(
    cn_name: impl Into<StrOrString<'s>>,
) -> Result<SslCertificate, SelfSignedCertError> {
    let cn_name = cn_name.into().to_string();
    let (certificate, key_pair) = generate_pk(cn_name)?;

    let mut reader = std::io::BufReader::new(key_pair.as_bytes());

    let private_key = rustls_pemfile::private_key(&mut reader)?;

    if private_key.is_none() {
        return Err(SelfSignedCertError::ErrorParsingPrivateKey);
    }

    let private_key = private_key.unwrap();

    let certified_key = crate::ssl::calc_cert_key(&private_key, vec![certificate.clone()])?;

    Ok(SslCertificate {
        certified_key,
        private_key,
        certificate,
    })
}

/// Certificate generation backed by rcgen's own ring crypto.
#[cfg(feature = "with-ring-crypto-providers")]
fn generate_pk(cn_name: String) -> Result<(CertificateDer<'static>, String), rcgen::Error> {
    use rcgen::*;

    let subject_alt_names = vec![cn_name];

    let certified_key = generate_simple_self_signed(subject_alt_names)?;

    let cert = certified_key.cert.der().clone();

    let key_pair = certified_key.signing_key.serialize_pem();

    Ok((cert, key_pair))
}

/// Certificate generation with no C anywhere: rcgen is built without its own
/// crypto backend, so we hand it a pure-Rust ECDSA P-256/SHA-256 signer.
///
/// The output is shaped to match the ring path above - same key algorithm, same
/// serial-number derivation, same rcgen defaults for validity and extensions -
/// so callers cannot tell which feature produced the certificate.
#[cfg(all(
    feature = "with-rust-crypto-providers",
    not(feature = "with-ring-crypto-providers")
))]
fn generate_pk(cn_name: String) -> Result<(CertificateDer<'static>, String), rcgen::Error> {
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{DerSignature, SigningKey as EcdsaSigningKey};
    use p256::elliptic_curve::Generate;
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    use rcgen::{CertificateParams, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey};
    use sha2::{Digest, Sha256};

    struct P256Signer {
        key: EcdsaSigningKey,
        public_der: Vec<u8>,
    }

    impl PublicKeyData for P256Signer {
        fn der_bytes(&self) -> &[u8] {
            &self.public_der
        }

        fn algorithm(&self) -> &'static SignatureAlgorithm {
            &rcgen::PKCS_ECDSA_P256_SHA256
        }
    }

    impl SigningKey for P256Signer {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            // PKCS_ECDSA_P256_SHA256 maps to ECDSA_P256_SHA256_ASN1_SIGNING, so
            // the signature must be ASN.1/DER encoded - not fixed-width r||s.
            let signature: DerSignature = self.key.sign(msg);
            Ok(signature.as_bytes().to_vec())
        }
    }

    let key = EcdsaSigningKey::generate();

    // NistP256::COMPRESS_POINTS is false, so this is the uncompressed 0x04||X||Y
    // form: the encoding ring also produces, and the one rcgen drops verbatim
    // into the SubjectPublicKeyInfo BIT STRING.
    let public_der = key.verifying_key().to_sec1_bytes().to_vec();
    let signer = P256Signer { key, public_der };

    let mut params = CertificateParams::new(vec![cn_name])?;

    // With its `crypto` feature rcgen derives the serial itself from the public
    // key; with no backend it requires the caller to supply one. Reproduce
    // rcgen's own scheme exactly: SHA-256 of the public key DER, first 20 bytes
    // (RFC 5280's maximum), MSB cleared so the DER integer stays non-negative.
    let mut serial = Sha256::digest(signer.der_bytes())[..20].to_vec();
    serial[0] &= 0x7f;
    params.serial_number = Some(SerialNumber::from_slice(&serial));

    let cert = params.self_signed(&signer)?;

    let key_pem = signer
        .key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|err| {
            rcgen::Error::PemError(format!("Can not encode the generated private key: {}", err))
        })?
        .to_string();

    Ok((cert.der().clone(), key_pem))
}

#[derive(Debug)]
pub enum SelfSignedCertError {
    IoError(std::io::Error),
    RcGenError(rcgen::Error),
    RusTlsError(tokio_rustls::rustls::Error),
    ErrorParsingPrivateKey,
}

impl From<std::io::Error> for SelfSignedCertError {
    fn from(err: std::io::Error) -> Self {
        Self::IoError(err)
    }
}

impl From<rcgen::Error> for SelfSignedCertError {
    fn from(err: rcgen::Error) -> Self {
        Self::RcGenError(err)
    }
}

impl From<tokio_rustls::rustls::Error> for SelfSignedCertError {
    fn from(err: tokio_rustls::rustls::Error) -> Self {
        Self::RusTlsError(err)
    }
}

#[cfg(test)]
mod tests {

    /// Asserts the same properties for both generation paths - rcgen's ring
    /// backend and our pure-Rust p256 signer - so the two features really are
    /// interchangeable. Also covers the provider-agnostic signing path:
    /// generation -> PEM -> rustls_pemfile -> ssl::load_signing_key ->
    /// installed CryptoProvider.
    #[test]
    fn generate_private_key() {
        let result = super::generate("localhost".to_string()).unwrap();

        assert!(!result.certificate.is_empty());
        assert!(!result.certified_key.cert.is_empty());

        let (rest, cert) = x509_parser::parse_x509_certificate(&result.certificate).unwrap();
        assert!(rest.is_empty(), "trailing bytes after the certificate");

        // ecdsa-with-SHA256 (RFC 5758) - rcgen's default, and what our signer
        // advertises through PKCS_ECDSA_P256_SHA256.
        assert_eq!(
            cert.signature_algorithm.algorithm.to_id_string(),
            "1.2.840.10045.4.3.2"
        );

        // RFC 5280 caps serial numbers at 20 bytes and requires a non-negative
        // integer; rcgen derives them from the public key hash.
        assert_eq!(cert.raw_serial().len(), 20);

        let sans: Vec<String> = cert
            .extensions()
            .iter()
            .filter_map(|itm| match itm.parsed_extension() {
                x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) => Some(
                    san.general_names
                        .iter()
                        .map(|itm| format!("{}", itm))
                        .collect::<Vec<_>>(),
                ),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(sans, vec!["DNSName(localhost)".to_string()]);

        // The generated key must be usable for signing, not just parseable.
        assert!(result
            .certified_key
            .key
            .choose_scheme(&[tokio_rustls::rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
            .is_some());
    }
}
