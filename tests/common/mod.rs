//! What the tests feed my-tls. `fixtures/` holds a throwaway RSA key, a certificate
//! for it and both in a PKCS#12 file - made for these tests only, with
//!
//! ```text
//! openssl req -x509 -newkey rsa:2048 -noenc -keyout key.pem -out cert.pem \
//!     -days 3650 -subj "/CN=my-tls-test"
//! openssl pkcs12 -export -inkey key.pem -in cert.pem -out client.p12 \
//!     -passout pass:my-tls-test-password
//! ```
#![allow(dead_code)]

use my_tls::tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use my_tls::MyTlsError;

pub const KEY_PEM: &[u8] = include_bytes!("../fixtures/key.pem");
pub const CERT_PEM: &[u8] = include_bytes!("../fixtures/cert.pem");
pub const P12: &[u8] = include_bytes!("../fixtures/client.p12");
pub const P12_PASSWORD: &str = "my-tls-test-password";

/// The certificate of `cert.pem`: its CN and when it expires.
pub const CERT_CN: &str = "my-tls-test";
pub const CERT_EXPIRES: &str = "2036-09-29T20:07:59";

pub fn p12_file() -> String {
    format!("{}/tests/fixtures/client.p12", env!("CARGO_MANIFEST_DIR"))
}

pub fn missing_file() -> String {
    format!(
        "{}/tests/fixtures/no-such-file.p12",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// A key no provider loads: 16 zero bytes taken for PKCS#8.
pub fn broken_key() -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(vec![0u8; 16].into())
}

/// The same 16 zero bytes as a PEM block: the PEM is fine, the key is not.
pub const BROKEN_KEY_PEM: &[u8] =
    b"-----BEGIN PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAA==\n-----END PRIVATE KEY-----\n";

/// A `CERTIFICATE` block that is not base64: `!` is byte 33.
pub const NOT_BASE64_CERT_PEM: &[u8] =
    b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";

/// A `CERTIFICATE` block with 16 zero bytes in it instead of X.509.
pub const NOT_X509_CERT_PEM: &[u8] =
    b"-----BEGIN CERTIFICATE-----\nAAAAAAAAAAAAAAAAAAAAAA==\n-----END CERTIFICATE-----\n";

/// Text with no PEM block in it at all.
pub const GARBAGE: &[u8] = b"this is not PEM";

pub fn cert_der() -> CertificateDer<'static> {
    my_tls::tokio_rustls::rustls::pki_types::pem::PemObject::from_pem_slice(CERT_PEM)
        .expect("cert.pem holds a certificate")
}

/// The base64 lines of `key.pem` - the part of a key no error may quote.
pub fn key_base64_lines() -> Vec<String> {
    std::str::from_utf8(KEY_PEM)
        .expect("key.pem is text")
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::to_string)
        .collect()
}

/// `key.pem` the way it ends up in a setting that lost its line breaks: one line,
/// with `glue` where each line break was. A checkout on Windows may have made them
/// CRLF.
pub fn key_pem_on_one_line(glue: &str) -> Vec<u8> {
    std::str::from_utf8(KEY_PEM)
        .expect("key.pem is text")
        .replace("\r\n", "\n")
        .replace('\n', glue)
        .into_bytes()
}

/// How a key no provider loads is refused: by the provider, or - with no provider
/// feature and none installed - for want of a provider to load it with.
pub fn assert_key_is_refused(err: &MyTlsError) {
    #[cfg(any(
        feature = "with-ring-crypto-providers",
        feature = "with-rust-crypto-providers"
    ))]
    assert!(matches!(err, MyTlsError::RustTlsError(_)), "{:?}", err);

    #[cfg(not(any(
        feature = "with-ring-crypto-providers",
        feature = "with-rust-crypto-providers"
    )))]
    assert!(matches!(err, MyTlsError::NoCryptoProvider), "{:?}", err);
}

/// Panics when `text` quotes any line of the key.
pub fn assert_no_key_content(text: &str) {
    for line in key_base64_lines() {
        // 16 base64 characters are 12 bytes of the key; a short tail is too short to tell
        for chunk in line.as_bytes().chunks(16).filter(|chunk| chunk.len() >= 8) {
            let chunk = std::str::from_utf8(chunk).expect("base64 is ascii");
            assert!(
                !text.contains(chunk),
                "the error quotes the key ({chunk}): {text}"
            );
        }
    }
}
