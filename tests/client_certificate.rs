//! `ClientCertificate`: a PKCS#12 file and its password come from the settings, so a
//! file that is not there, is not PKCS#12 or does not open with the password - and a
//! key no provider loads - is an error, not a panic.
mod common;

use my_tls::tokio_rustls::rustls::pki_types::PrivateKeyDer;
use my_tls::{ClientCertificate, MyTlsError};

fn broken_certificate() -> ClientCertificate {
    ClientCertificate {
        private_key: common::broken_key(),
        cert_chain: vec![common::cert_der()],
    }
}

/// `ClientCertificate` is not `Debug`, so `unwrap_err` is not there for it.
fn refused(result: Result<ClientCertificate, MyTlsError>) -> MyTlsError {
    match result {
        Ok(_) => panic!("must be refused"),
        Err(err) => err,
    }
}

#[test]
fn get_certified_key_with_a_key_no_provider_loads() {
    let err = broken_certificate().get_certified_key().unwrap_err();

    common::assert_key_is_refused(&err);
}

#[test]
fn a_client_config_with_a_key_no_provider_loads() {
    let err = my_tls::create_tls_client_config_ex(&Some(broken_certificate()), false).unwrap_err();
    common::assert_key_is_refused(&err);

    let err = my_tls::create_tls_client_config(&Some(broken_certificate())).unwrap_err();
    common::assert_key_is_refused(&err);
}

#[test]
fn from_pkcs12_with_garbage() {
    let err = refused(ClientCertificate::from_pkcs12(
        common::GARBAGE,
        common::P12_PASSWORD,
    ));

    assert!(
        matches!(
            err,
            MyTlsError::Pkcs12Error(p12_keystore::error::Error::DerError(_))
        ),
        "{:?}",
        err
    );
}

#[test]
fn from_pkcs12_with_a_wrong_password() {
    let err = refused(ClientCertificate::from_pkcs12(
        common::P12,
        "wrong-password",
    ));

    assert!(
        matches!(
            err,
            MyTlsError::Pkcs12Error(p12_keystore::error::Error::MacError(_))
        ),
        "{:?}",
        err
    );
}

/// The password is a secret of its own: an error does not repeat it, whether the
/// password or the content is what is wrong.
#[test]
fn the_password_is_not_in_the_error() {
    let wrong = "a-wrong-password-of-its-own";

    for (content, password) in [
        (common::P12, wrong),
        (common::GARBAGE, common::P12_PASSWORD),
        (common::GARBAGE, wrong),
    ] {
        let err = refused(ClientCertificate::from_pkcs12(content, password));

        for text in [format!("{}", err), format!("{:?}", err)] {
            assert!(!text.contains(password), "{}", text);
        }
    }
}

#[test]
fn from_pkcs12_with_the_right_password() {
    let cert = ClientCertificate::from_pkcs12(common::P12, common::P12_PASSWORD).unwrap();

    assert!(matches!(cert.private_key, PrivateKeyDer::Pkcs8(_)));
    assert_eq!(cert.cert_chain, vec![common::cert_der()]);
}

#[tokio::test]
async fn from_pks12_file_that_is_not_there() {
    let err = refused(
        ClientCertificate::from_pks12_file(&common::missing_file(), common::P12_PASSWORD).await,
    );

    match &err {
        MyTlsError::CanNotReadFile { file_name, err } => {
            assert_eq!(file_name, &common::missing_file());
            assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        }
        other => panic!("unexpected error {:?}", other),
    }
}

#[tokio::test]
async fn from_pks12_file_that_is_there() {
    let cert = ClientCertificate::from_pks12_file(&common::p12_file(), common::P12_PASSWORD)
        .await
        .unwrap();

    assert_eq!(cert.cert_chain, vec![common::cert_der()]);
}

/// The other direction: a certificate a provider loads makes a client config.
#[cfg(any(
    feature = "with-ring-crypto-providers",
    feature = "with-rust-crypto-providers"
))]
#[test]
fn a_certificate_that_can_be_used() {
    let cert = ClientCertificate::from_pkcs12(common::P12, common::P12_PASSWORD).unwrap();

    cert.get_certified_key().unwrap();
    my_tls::create_tls_client_config(&Some(cert)).unwrap();
}

#[cfg(all(
    any(
        feature = "with-ring-crypto-providers",
        feature = "with-rust-crypto-providers"
    ),
    not(feature = "dangerous-tls")
))]
#[test]
fn accepting_any_certificate_without_the_dangerous_tls_feature() {
    let err = my_tls::create_tls_client_config_ex(&None, true).unwrap_err();

    assert!(
        matches!(err, MyTlsError::DangerousTlsIsNotEnabled),
        "{:?}",
        err
    );
}

/// The verifier that accepts anything is handed the provider the config is built with.
#[cfg(all(
    any(
        feature = "with-ring-crypto-providers",
        feature = "with-rust-crypto-providers"
    ),
    feature = "dangerous-tls"
))]
#[test]
fn accepting_any_certificate_with_the_dangerous_tls_feature() {
    let cert = ClientCertificate::from_pkcs12(common::P12, common::P12_PASSWORD).unwrap();

    my_tls::create_tls_client_config_ex(&None, true).unwrap();
    my_tls::create_tls_client_config_ex(&Some(cert), true).unwrap();
}
