use rust_extensions::StrOrString;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::MyTlsError;

pub struct SslCertificate {
    pub certified_key: tokio_rustls::rustls::sign::CertifiedKey,
    pub private_key: PrivateKeyDer<'static>,
    pub certificate: CertificateDer<'static>,
}

pub fn generate<'s>(cn_name: impl Into<StrOrString<'s>>) -> Result<SslCertificate, MyTlsError> {
    let cn_name = cn_name.into().to_string();
    let (certificate, key_pair) = generate_pk(cn_name)?;

    let private_key = crate::cert_info::load_private_key(key_pair.into_bytes())?;

    let certified_key = crate::ssl::calc_cert_key(&private_key, vec![certificate.clone()])?;

    Ok(SslCertificate {
        certified_key,
        private_key,
        certificate,
    })
}

/// What both ways of generation below put into a certificate. rcgen takes the name for the
/// SAN only, and its default subject is `CN=rcgen self signed cert`.
fn certificate_params(cn_name: String) -> Result<rcgen::CertificateParams, rcgen::Error> {
    let mut params = rcgen::CertificateParams::new(vec![cn_name.clone()])?;

    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn_name);

    Ok(params)
}

/// Certificate generation backed by rcgen's own ring crypto.
#[cfg(feature = "with-ring-crypto-providers")]
fn generate_pk(cn_name: String) -> Result<(CertificateDer<'static>, String), rcgen::Error> {
    use rcgen::{KeyPair, PKCS_ECDSA_P384_SHA384};

    // The algorithm is named, not left to `KeyPair::generate`: rcgen has already changed
    // its default once, and the pure-Rust path below has to make the same certificate.
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;

    let cert = certificate_params(cn_name)?.self_signed(&key_pair)?;

    Ok((cert.der().clone(), key_pair.serialize_pem()))
}

/// Certificate generation with no C anywhere: rcgen is built without its own
/// crypto backend, so we hand it a pure-Rust ECDSA P-384/SHA-384 signer.
///
/// The output is shaped to match the ring path above - same key algorithm, same
/// serial-number derivation, same rcgen defaults for validity and extensions -
/// so callers cannot tell which feature produced the certificate.
#[cfg(all(
    feature = "with-rust-crypto-providers",
    not(feature = "with-ring-crypto-providers")
))]
fn generate_pk(cn_name: String) -> Result<(CertificateDer<'static>, String), rcgen::Error> {
    use p384::ecdsa::signature::Signer;
    use p384::ecdsa::{DerSignature, SigningKey as EcdsaSigningKey};
    use p384::elliptic_curve::Generate;
    use p384::pkcs8::{EncodePrivateKey, LineEnding};
    use rcgen::{PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey};
    use sha2::{Digest, Sha256};

    struct P384Signer {
        key: EcdsaSigningKey,
        public_der: Vec<u8>,
    }

    impl PublicKeyData for P384Signer {
        fn der_bytes(&self) -> &[u8] {
            &self.public_der
        }

        fn algorithm(&self) -> &'static SignatureAlgorithm {
            &rcgen::PKCS_ECDSA_P384_SHA384
        }
    }

    impl SigningKey for P384Signer {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            // PKCS_ECDSA_P384_SHA384 maps to ECDSA_P384_SHA384_ASN1_SIGNING, so
            // the signature must be ASN.1/DER encoded - not fixed-width r||s.
            let signature: DerSignature = self.key.sign(msg);
            Ok(signature.as_bytes().to_vec())
        }
    }

    let key = EcdsaSigningKey::generate();

    // NistP384::COMPRESS_POINTS is false, so this is the uncompressed 0x04||X||Y
    // form: the encoding ring also produces, and the one rcgen drops verbatim
    // into the SubjectPublicKeyInfo BIT STRING.
    let public_der = key.verifying_key().to_sec1_bytes().to_vec();
    let signer = P384Signer { key, public_der };

    let mut params = certificate_params(cn_name)?;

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

#[cfg(test)]
mod tests {

    /// Asserts the same properties for both generation paths - rcgen's ring
    /// backend and our pure-Rust p384 signer - so the two features really are
    /// interchangeable. Also covers the provider-agnostic signing path:
    /// generation -> PEM -> load_private_key -> ssl::load_signing_key ->
    /// installed CryptoProvider.
    #[test]
    fn generate_private_key() {
        let result = super::generate("localhost".to_string()).unwrap();

        assert!(!result.certificate.is_empty());
        assert!(!result.certified_key.cert.is_empty());

        let (rest, cert) = x509_parser::parse_x509_certificate(&result.certificate).unwrap();
        assert!(rest.is_empty(), "trailing bytes after the certificate");

        // ecdsa-with-SHA384 (RFC 5758) - what both paths sign with.
        assert_eq!(
            cert.signature_algorithm.algorithm.to_id_string(),
            "1.2.840.10045.4.3.3"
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
        assert_eq!(cert.subject().to_string(), "CN=localhost");

        // The generated key must be usable for signing, not just parseable.
        assert!(result
            .certified_key
            .key
            .choose_scheme(&[tokio_rustls::rustls::SignatureScheme::ECDSA_NISTP384_SHA384])
            .is_some());
    }
}
