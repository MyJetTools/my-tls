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

/// A key put into a setting as one line: `rustls-pemfile` takes the whole line for the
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

/// `load_private_key` and `load_certs` find what `rustls_pemfile::private_key` and
/// `rustls_pemfile::certs` find, and fail where they fail - only what they report
/// differs.
#[test]
fn keys_and_certificates_are_found_where_rustls_pemfile_finds_them() {
    let crlf = |src: Vec<u8>| {
        String::from_utf8(src)
            .unwrap()
            .replace('\n', "\r\n")
            .into_bytes()
    };

    let inputs: Vec<Vec<u8>> = vec![
        common::KEY_PEM.to_vec(),
        common::CERT_PEM.to_vec(),
        [common::KEY_PEM, common::CERT_PEM].concat(),
        [common::CERT_PEM, common::KEY_PEM, common::CERT_PEM].concat(),
        crlf([common::CERT_PEM, common::KEY_PEM].concat()),
        common::KEY_PEM.strip_suffix(b"\n").unwrap().to_vec(),
        [b"text before\n", common::KEY_PEM, b"text after"].concat(),
        my_tls::crl::EMPTY_CRL.as_bytes().to_vec(),
        common::BROKEN_KEY_PEM.to_vec(),
        common::NOT_BASE64_CERT_PEM.to_vec(),
        common::NOT_X509_CERT_PEM.to_vec(),
        [common::NOT_BASE64_CERT_PEM, common::KEY_PEM].concat(),
        common::GARBAGE.to_vec(),
        Vec::new(),
        common::key_pem_on_one_line(""),
        common::key_pem_on_one_line(" "),
        common::key_pem_on_one_line("\\n"),
    ];

    for input in inputs {
        let expected = rustls_pemfile::private_key(&mut input.as_slice())
            .map(|key| key.map(key_of))
            .map_err(|_| ());
        let found = match cert_info::load_private_key(input.clone()) {
            Ok(key) => Ok(Some(key_of(key))),
            Err(MyTlsError::NoPrivateKey) => Ok(None),
            Err(_) => Err(()),
        };
        assert_eq!(found, expected, "{}", String::from_utf8_lossy(&input));

        let expected = rustls_pemfile::certs(&mut input.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ());
        let found = cert_info::load_certs(input.clone()).map_err(|_| ());
        assert_eq!(found, expected, "{}", String::from_utf8_lossy(&input));
    }
}
