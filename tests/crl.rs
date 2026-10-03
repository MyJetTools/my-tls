//! `crl::read`: the CRL comes from a file the settings name, so text that is not PEM,
//! a block that is not DER and PEM that is not a CRL are errors, not panics.
mod common;

use my_tls::{MyTlsError, PemError};

/// An `X509 CRL` block with 16 zero bytes in it instead of DER.
const NOT_DER_CRL_PEM: &[u8] =
    b"-----BEGIN X509 CRL-----\nAAAAAAAAAAAAAAAAAAAAAA==\n-----END X509 CRL-----\n";

#[test]
fn garbage() {
    let err = my_tls::crl::read(common::GARBAGE).unwrap_err();

    assert!(
        matches!(err, MyTlsError::PemError(PemError::NoBlock)),
        "{:?}",
        err
    );
}

#[test]
fn a_crl_block_that_is_not_der() {
    let err = my_tls::crl::read(NOT_DER_CRL_PEM).unwrap_err();

    assert!(matches!(err, MyTlsError::X509Error(_)), "{:?}", err);
}

#[test]
fn a_pem_that_is_not_a_crl() {
    let err = my_tls::crl::read(common::CERT_PEM).unwrap_err();

    assert!(matches!(err, MyTlsError::NotACrl), "{:?}", err);
}

#[test]
fn the_empty_crl() {
    assert!(my_tls::crl::read(my_tls::crl::EMPTY_CRL.as_bytes())
        .unwrap()
        .is_empty());
}

/// A key file given where a CRL is expected, with an empty line in it: the `pem` crate
/// takes the lines above it for headers and quotes the first one.
#[test]
fn a_key_given_for_a_crl_is_not_quoted() {
    let key = std::str::from_utf8(common::KEY_PEM).unwrap();
    let mut lines: Vec<&str> = key.lines().collect();
    lines.insert(4, "");
    let key = lines.join("\n");

    let err = my_tls::crl::read(key.as_bytes()).unwrap_err();

    assert!(
        matches!(err, MyTlsError::PemError(PemError::InvalidHeaders)),
        "{:?}",
        err
    );
    common::assert_no_key_content(&format!("{}", err));
    common::assert_no_key_content(&format!("{:?}", err));
}
