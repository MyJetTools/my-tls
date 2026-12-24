//! `cert_info`: a private key and a certificate file come from the settings, so a key
//! no provider loads, a block that is not base64 or not X.509, and a file with no
//! certificate in it are errors, not panics - and none of them quotes the key.
mod common;

use my_tls::cert_info::{self, SslCertificate};
use my_tls::tokio_rustls::rustls::pki_types::PrivateKeyDer;
use my_tls::{MyTlsError, PemError};

#[test]
fn a_certificate_block_that_is_not_base64() {
    let err = SslCertificate::new(
        common::KEY_PEM.to_vec(),
        common::NOT_BASE64_CERT_PEM.to_vec(),
    )
    .unwrap_err();

    assert!(
        matches!(err, MyTlsError::PemError(PemError::NotBase64)),
        "{:?}",
        err
    );
}

#[test]
fn load_certs_with_a_block_that_is_not_base64() {
    let err = cert_info::load_certs(common::NOT_BASE64_CERT_PEM.to_vec()).unwrap_err();

    assert!(
        matches!(err, MyTlsError::PemError(PemError::NotBase64)),
        "{:?}",
        err
    );
}

#[test]
fn a_key_no_provider_loads() {
    let err = SslCertificate::new(common::BROKEN_KEY_PEM.to_vec(), common::CERT_PEM.to_vec())
        .unwrap_err();

    common::assert_key_is_refused(&err);
}

#[test]
fn calc_cert_key_with_a_key_no_provider_loads() {
    let err =
        my_tls::ssl::calc_cert_key(&common::broken_key(), vec![common::cert_der()]).unwrap_err();

    common::assert_key_is_refused(&err);
}

/// `get_cert_info` would have nothing to read, so `new` refuses it - the key file
/// given for the certificates as well.
#[test]
fn a_file_without_certificates() {
    for certificates in [common::GARBAGE, common::KEY_PEM] {
        let err = SslCertificate::new(common::KEY_PEM.to_vec(), certificates.to_vec()).unwrap_err();

        assert!(matches!(err, MyTlsError::NoCertificate), "{:?}", err);
    }
}

#[cfg(any(
    feature = "with-ring-crypto-providers",
    feature = "with-rust-crypto-providers"
))]
#[test]
fn a_certificate_block_that_is_not_x509() {
    let cert =
        SslCertificate::new(common::KEY_PEM.to_vec(), common::NOT_X509_CERT_PEM.to_vec()).unwrap();

    let err = cert.get_cert_info().unwrap_err();

    assert!(matches!(err, MyTlsError::X509Error(_)), "{:?}", err);
}

#[cfg(any(
    feature = "with-ring-crypto-providers",
    feature = "with-rust-crypto-providers"
))]
#[test]
fn a_certificate_that_can_be_used() {
    let cert = SslCertificate::new(common::KEY_PEM.to_vec(), common::CERT_PEM.to_vec()).unwrap();

    let info = cert.get_cert_info().unwrap();

    assert_eq!(info.cn, common::CERT_CN);
    assert!(
        info.expires.to_rfc3339().starts_with(common::CERT_EXPIRES),
        "{}",
        info.expires.to_rfc3339()
    );
}

#[cfg(any(
    feature = "with-ring-crypto-providers",
    feature = "with-rust-crypto-providers"
))]
fn info_of(certificates: &[u8]) -> cert_info::CertificateInfo {
    SslCertificate::new(common::KEY_PEM.to_vec(), certificates.to_vec())
        .unwrap()
        .get_cert_info()
        .unwrap()
}

/// The name is the one of the certificate: neither the rest of its subject nor anything of
/// its issuer is a part of it. The chain is good for as long as every certificate of it is.
#[cfg(any(
    feature = "with-ring-crypto-providers",
    feature = "with-rust-crypto-providers"
))]
#[test]
fn the_info_of_a_chain() {
    let info = info_of(common::CHAIN_PEM);

    assert_eq!(info.cn, "my-tls-test");
    assert_eq!(info.expires.to_rfc3339(), "2035-01-01T00:00:00+00:00");
}

#[cfg(any(
    feature = "with-ring-crypto-providers",
    feature = "with-rust-crypto-providers"
))]
#[test]
fn a_certificate_without_a_cn_is_named_after_its_san() {
    assert_eq!(info_of(common::NO_CN_CHAIN_PEM).cn, "no-cn.my-tls-test");
    assert_eq!(info_of(common::NO_EXPIRY_PEM).cn, "127.0.0.1");
}

/// Seconds that far in the future look like milliseconds of 1978.
#[cfg(any(
    feature = "with-ring-crypto-providers",
    feature = "with-rust-crypto-providers"
))]
#[test]
fn a_certificate_that_never_expires() {
    assert_eq!(
        info_of(common::NO_EXPIRY_PEM).expires.to_rfc3339(),
        "9999-12-31T23:59:59+00:00"
    );
}

#[cfg(any(
    feature = "with-ring-crypto-providers",
    feature = "with-rust-crypto-providers"
))]
#[test]
fn a_key_of_another_certificate() {
    for certificates in [common::CERT_PEM, common::CHAIN_PEM] {
        let err =
            SslCertificate::new(common::OTHER_KEY_PEM.to_vec(), certificates.to_vec()).unwrap_err();

        assert!(matches!(err, MyTlsError::KeyMismatch), "{:?}", err);
    }
}

/// There is a key in the file, so "no private key found" would send one looking for the
/// wrong file. A key without a passphrase next to it is still the one that is taken.
#[test]
fn an_encrypted_key() {
    for encrypted in common::ENCRYPTED_KEYS_PEM {
        let err = cert_info::load_private_key(encrypted.to_vec()).unwrap_err();
        assert!(matches!(err, MyTlsError::EncryptedPrivateKey), "{:?}", err);
    }

    let both = [common::ENCRYPTED_KEYS_PEM[0], common::KEY_PEM].concat();
    cert_info::load_private_key(both).unwrap();
}

/// A key put into a setting as one line: the PEM parser takes the whole line for the
/// BEGIN one and quotes it.
#[test]
fn a_key_that_lost_its_line_breaks_is_not_quoted() {
    for glue in ["", " ", "\\n"] {
        let key = common::key_pem_on_one_line(glue);

        let err = cert_info::load_private_key(key.clone()).unwrap_err();
        assert!(
            matches!(
                err,
                MyTlsError::PemError(PemError::MissingEndLine | PemError::InvalidBeginLine)
            ),
            "{:?}",
            err
        );

        let err_of_new = SslCertificate::new(key, common::CERT_PEM.to_vec()).unwrap_err();

        for err in [err, err_of_new] {
            common::assert_no_key_content(&format!("{}", err));
            common::assert_no_key_content(&format!("{:?}", err));
        }
    }
}

#[test]
fn a_file_without_a_private_key() {
    for src in [common::CERT_PEM, common::GARBAGE, b""] {
        let err = cert_info::load_private_key(src.to_vec()).unwrap_err();

        assert!(matches!(err, MyTlsError::NoPrivateKey), "{:?}", err);
    }
}

fn key_of(key: PrivateKeyDer<'static>) -> (&'static str, Vec<u8>) {
    match key {
        PrivateKeyDer::Pkcs1(key) => ("pkcs1", key.secret_pkcs1_der().to_vec()),
        PrivateKeyDer::Pkcs8(key) => ("pkcs8", key.secret_pkcs8_der().to_vec()),
        PrivateKeyDer::Sec1(key) => ("sec1", key.secret_sec1_der().to_vec()),
        _ => ("other", Vec::new()),
    }
}

/// What `load_private_key` and `load_certs` find in a PEM text: the first private key
/// and every certificate, whatever else is around them. `Err` is a text they refuse - a
/// broken block is reported even when it is not of the kind that is looked for.
#[test]
fn keys_and_certificates_are_found_in_any_pem_text() {
    let crlf = |src: Vec<u8>| {
        String::from_utf8(src)
            .unwrap()
            .replace("\r\n", "\n")
            .replace('\n', "\r\n")
            .into_bytes()
    };

    let key = || {
        Ok(Some((
            "pkcs8",
            pem::parse(common::KEY_PEM).unwrap().into_contents(),
        )))
    };
    let cert = || common::cert_der().to_vec();
    let zeros = || vec![0u8; 16];

    type Key = Result<Option<(&'static str, Vec<u8>)>, ()>;
    type Certs = Result<Vec<Vec<u8>>, ()>;

    let cases: Vec<(Vec<u8>, Key, Certs)> = vec![
        (common::KEY_PEM.to_vec(), key(), Ok(vec![])),
        (common::CERT_PEM.to_vec(), Ok(None), Ok(vec![cert()])),
        (
            [common::KEY_PEM, common::CERT_PEM].concat(),
            key(),
            Ok(vec![cert()]),
        ),
        (
            [common::CERT_PEM, common::KEY_PEM, common::CERT_PEM].concat(),
            key(),
            Ok(vec![cert(), cert()]),
        ),
        (
            crlf([common::CERT_PEM, common::KEY_PEM].concat()),
            key(),
            Ok(vec![cert()]),
        ),
        (
            common::KEY_PEM.trim_ascii_end().to_vec(),
            key(),
            Ok(vec![]),
        ),
        (
            [b"text before\n", common::KEY_PEM, b"text after"].concat(),
            key(),
            Ok(vec![]),
        ),
        (
            b"-----BEGIN RSA PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAA==\n-----END RSA PRIVATE KEY-----\n".to_vec(),
            Ok(Some(("pkcs1", zeros()))),
            Ok(vec![]),
        ),
        (
            b"-----BEGIN EC PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAA==\n-----END EC PRIVATE KEY-----\n".to_vec(),
            Ok(Some(("sec1", zeros()))),
            Ok(vec![]),
        ),
        (
            my_tls::crl::EMPTY_CRL.as_bytes().to_vec(),
            Ok(None),
            Ok(vec![]),
        ),
        (
            common::BROKEN_KEY_PEM.to_vec(),
            Ok(Some(("pkcs8", zeros()))),
            Ok(vec![]),
        ),
        (common::NOT_BASE64_CERT_PEM.to_vec(), Err(()), Err(())),
        (
            common::NOT_X509_CERT_PEM.to_vec(),
            Ok(None),
            Ok(vec![zeros()]),
        ),
        (
            [common::NOT_BASE64_CERT_PEM, common::KEY_PEM].concat(),
            Err(()),
            Err(()),
        ),
        // The key is found before the broken block is reached.
        (
            [common::KEY_PEM, common::NOT_BASE64_CERT_PEM].concat(),
            key(),
            Err(()),
        ),
        (common::GARBAGE.to_vec(), Ok(None), Ok(vec![])),
        (Vec::new(), Ok(None), Ok(vec![])),
        (common::key_pem_on_one_line(""), Err(()), Err(())),
        (common::key_pem_on_one_line(" "), Err(()), Err(())),
        (common::key_pem_on_one_line("\\n"), Err(()), Err(())),
    ];

    for (input, expected_key, expected_certs) in cases {
        let found = match cert_info::load_private_key(input.clone()) {
            Ok(key) => Ok(Some(key_of(key))),
            Err(MyTlsError::NoPrivateKey) => Ok(None),
            Err(_) => Err(()),
        };
        assert_eq!(found, expected_key, "{}", String::from_utf8_lossy(&input));

        let found = cert_info::load_certs(input.clone())
            .map(|certs| certs.iter().map(|cert| cert.to_vec()).collect())
            .map_err(|_| ());
        assert_eq!(found, expected_certs, "{}", String::from_utf8_lossy(&input));
    }
}
