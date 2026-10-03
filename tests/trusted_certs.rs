//! `pem_to_der` and `get_trusted_certs`: the certificates added to the bundled ones
//! come from the settings, so a block of them that is not PEM is an error, not a
//! panic. The bundle itself is a part of the crate, and every block of it is trusted.
mod common;

use my_tls::{CertificatesIterator, MyTlsError, PemError, ALL_CERTIFICATES, ROOT_CERT_STORE};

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

fn begin_lines(src: &[u8]) -> usize {
    src.windows(BEGIN.len())
        .filter(|window| *window == BEGIN)
        .count()
}

const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const END: &[u8] = b"-----END CERTIFICATE-----";

/// Every certificate of the bundle - as many as it has BEGIN lines - is found, is PEM
/// that decodes, and is trusted. The bundle has no line break after its last END line.
#[test]
fn every_certificate_of_the_bundle_is_trusted() {
    let blocks: Vec<_> = CertificatesIterator::new(ALL_CERTIFICATES).collect();
    assert_eq!(blocks.len(), begin_lines(ALL_CERTIFICATES));

    for (from, to) in blocks.iter().copied() {
        my_tls::pem_to_der(&ALL_CERTIFICATES[from..to]).unwrap();
    }

    assert_eq!(ROOT_CERT_STORE.len(), blocks.len());
    assert_eq!(my_tls::get_trusted_certs(None).unwrap().len(), blocks.len());
}

/// A root bundle holds certificate authorities only. A server certificate in it is a
/// trust anchor all the same: whoever holds its key could issue a certificate for any
/// name, and every client of `ROOT_CERT_STORE` would take it.
#[test]
fn the_bundle_holds_no_server_certificate() {
    for (from, to) in CertificatesIterator::new(ALL_CERTIFICATES) {
        let der = my_tls::pem_to_der(&ALL_CERTIFICATES[from..to]).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();

        let is_ca = cert
            .basic_constraints()
            .unwrap()
            .map(|basic_constraints| basic_constraints.value.ca);

        assert_eq!(is_ca, Some(true), "{} is not a CA", cert.subject());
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
