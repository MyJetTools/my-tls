//! `pem_to_der` and `get_trusted_certs`: the certificates added to the bundled ones
//! come from the settings, so what can not be trusted in them is an error - not a panic,
//! and not a certificate left out in silence.
mod common;

use my_tls::{CertificatesIterator, MyTlsError, PemError, ROOT_CERT_STORE};

#[test]
fn pem_to_der_with_garbage() {
    let err = my_tls::pem_to_der(common::GARBAGE).unwrap_err();

    assert!(
        matches!(err, MyTlsError::PemError(PemError::NoBlock)),
        "{:?}",
        err
    );
}

#[test]
fn other_certs_with_a_block_that_is_not_base64() {
    let err = my_tls::get_trusted_certs(Some(common::NOT_BASE64_CERT_PEM)).unwrap_err();

    assert!(
        matches!(err, MyTlsError::PemError(PemError::NotBase64)),
        "{:?}",
        err
    );
}

#[test]
fn other_certs_are_trusted_too() {
    let store = my_tls::get_trusted_certs(Some(common::CERT_PEM)).unwrap();

    assert_eq!(store.len(), ROOT_CERT_STORE.len() + 1);
}

const END: &[u8] = b"-----END CERTIFICATE-----";

/// The bundled ones are Mozilla's, all of them.
#[test]
fn the_bundled_certificates_are_trusted() {
    assert!(!webpki_roots::TLS_SERVER_ROOTS.is_empty());

    for store in [
        ROOT_CERT_STORE.as_ref(),
        &my_tls::get_trusted_certs(None).unwrap(),
    ] {
        assert_eq!(store.roots, webpki_roots::TLS_SERVER_ROOTS);
    }
}

/// The settings name a file to be trusted, and there is nothing in it to trust.
#[test]
fn other_certs_without_a_certificate() {
    for other_certs in [common::GARBAGE, common::KEY_PEM, b""] {
        let err = my_tls::get_trusted_certs(Some(other_certs)).unwrap_err();

        assert!(matches!(err, MyTlsError::NoCertificate), "{:?}", err);
    }
}

#[test]
fn other_certs_with_a_block_that_is_not_x509() {
    for other_certs in [
        common::NOT_X509_CERT_PEM.to_vec(),
        [common::CERT_PEM, common::NOT_X509_CERT_PEM].concat(),
    ] {
        let err = my_tls::get_trusted_certs(Some(&other_certs)).unwrap_err();

        assert!(matches!(err, MyTlsError::X509Error(_)), "{:?}", err);
    }
}

/// The certificate that is cut short is not left out in silence, wherever it is.
#[test]
fn other_certs_that_are_cut_short() {
    let cut = &common::CERT_PEM[..common::CERT_PEM.len() / 2];

    for other_certs in [
        cut.to_vec(),
        [common::CERT_PEM, cut].concat(),
        [cut, common::CERT_PEM].concat(),
    ] {
        let err = my_tls::get_trusted_certs(Some(&other_certs)).unwrap_err();

        assert!(
            matches!(err, MyTlsError::PemError(PemError::MissingEndLine)),
            "{:?}",
            err
        );
    }
}

/// A file of certificates the settings name, saved with no line break after its last
/// END line: its last certificate is trusted too.
#[test]
fn other_certs_without_a_line_break_at_the_end_are_trusted_too() {
    let cert = common::CERT_PEM.trim_ascii_end();
    assert!(cert.ends_with(END));

    let store = my_tls::get_trusted_certs(Some(cert)).unwrap();

    assert_eq!(store.len(), ROOT_CERT_STORE.len() + 1);
}

/// Cut a bundle of two certificates at every length: every block that is whole in
/// what is left is found - the one that ends exactly where the input ends as well -
/// and nothing else is.
#[test]
fn the_iterator_finds_every_whole_block() {
    let two = [common::CERT_PEM, common::CERT_PEM].concat();

    let ends: Vec<usize> = two
        .windows(END.len())
        .enumerate()
        .filter(|(_, window)| *window == END)
        .map(|(pos, _)| pos + END.len())
        .collect();
    assert_eq!(ends.len(), 2);

    for len in 0..=two.len() {
        let whole = ends.iter().filter(|end| **end <= len).count();

        assert_eq!(
            CertificatesIterator::new(&two[..len]).count(),
            whole,
            "cut at {} of {}",
            len,
            two.len()
        );
    }
}

/// What `CertificatesIterator` points at is always inside its input and always one
/// whole block: cut a bundle of two certificates at every length, and at every length
/// with a byte in the middle of one of its markers changed.
#[test]
fn the_iterator_never_points_outside_its_input() {
    let two = [common::CERT_PEM, common::CERT_PEM].concat();

    let mut inputs = Vec::new();
    for len in 0..=two.len() {
        inputs.push(two[..len].to_vec());
    }
    for pos in 0..two.len() {
        if two[pos] == b'-' {
            let mut broken = two.clone();
            broken[pos] = b'x';
            inputs.push(broken);
        }
    }

    for input in inputs {
        for (from, to) in CertificatesIterator::new(&input) {
            assert!(
                from < to && to <= input.len(),
                "{from}..{to} of {}",
                input.len()
            );

            let block = &input[from..to];
            assert!(block.starts_with(b"-----BEGIN CERTIFICATE-----"));
            assert!(block.ends_with(b"-----END CERTIFICATE-----"));
        }
    }
}
