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

/// The lists of several authorities in one file, a certificate among them: every revoked
/// certificate counts, not the ones of the first list only.
#[test]
fn every_list_of_the_file_is_read() {
    for src in [
        common::CRLS_PEM.to_vec(),
        [common::CERT_PEM, common::CRLS_PEM, common::CERT_PEM].concat(),
    ] {
        let revoked: Vec<_> = my_tls::crl::read(&src)
            .unwrap()
            .iter()
            .map(|record| (record.serial.to_string(), record.revoked.to_rfc3339()))
            .collect();

        assert_eq!(
            revoked,
            [
                (0x1001.to_string(), "2026-12-01T00:00:00+00:00".to_string()),
                (0x1002.to_string(), "2026-12-02T00:00:00+00:00".to_string()),
            ]
        );
    }
}

/// Cut the file at every length past the BEGIN line of its last list: whatever is lost,
/// it is an error and not a shorter list of revoked certificates.
#[test]
fn a_list_that_is_cut_short() {
    let src = common::CRLS_PEM.trim_ascii_end();
    let begin = b"-----BEGIN X509 CRL-----";
    let last = src
        .windows(begin.len())
        .rposition(|window| window == begin)
        .unwrap();

    for len in last + begin.len()..src.len() {
        let err = my_tls::crl::read(&src[..len]).unwrap_err();

        assert!(
            matches!(err, MyTlsError::PemError(PemError::MissingEndLine)),
            "cut at {} of {}: {:?}",
            len,
            src.len(),
            err
        );
    }

    assert_eq!(my_tls::crl::read(src).unwrap().len(), 2);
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
