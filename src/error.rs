use std::fmt;

const NO_CRYPTO_PROVIDER: &str = "No rustls CryptoProvider is installed for this process. Enable either the 'with-ring-crypto-providers' or the 'with-rust-crypto-providers' feature of the my-tls crate, or call CryptoProvider::install_default() yourself before using my-tls";

/// The error of every my-tls call that can fail.
///
/// A certificate, its private key, a PKCS#12 file and its password, a bundle of
/// trusted certificates and a CRL are read from files the settings of a service name,
/// so a broken one is a broken setting: it is reported, not panicked on.
///
/// The text of an error says what is wrong and never quotes a password or a private
/// key. The PEM parsers quote the line they stumble on, and a key that lost its line
/// breaks in a setting is a single line - so what they report is kept as a
/// [`PemError`], which is the reason only.
///
/// `#[non_exhaustive]`: `MyTlsError::RcGenError` exists only with a provider
/// feature, so consumers must already carry a catch-all arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum MyTlsError {
    /// A file can not be read: it is not there, or it can not be opened.
    CanNotReadFile {
        file_name: String,
        err: std::io::Error,
    },
    IoError(std::io::Error),
    /// The PEM text is broken.
    PemError(PemError),
    /// A certificate or a CRL is not X.509 DER.
    X509Error(x509_parser::error::X509Error),
    /// The PKCS#12 content can not be opened: the password is wrong, or the content is
    /// damaged or is not PKCS#12 at all.
    Pkcs12Error(p12_keystore::error::Error),
    /// rustls refused - most often the installed `CryptoProvider` can not load the
    /// private key.
    RustTlsError(tokio_rustls::rustls::Error),
    /// There is no private key in the PEM text or in the PKCS#12 content.
    NoPrivateKey,
    /// The private key of the PEM text is encrypted, and my-tls has no passphrase for it.
    EncryptedPrivateKey,
    /// The private key belongs to another certificate: every handshake would fail.
    KeyMismatch,
    /// There is no certificate in the PEM text.
    NoCertificate,
    /// The PEM text given for a CRL holds something else.
    NotACrl,
    /// No rustls `CryptoProvider` is installed for the process.
    NoCryptoProvider,
    /// `accept_invalid_certificate == true` without the `dangerous-tls` feature.
    DangerousTlsIsNotEnabled,
    #[cfg(any(
        feature = "with-ring-crypto-providers",
        feature = "with-rust-crypto-providers"
    ))]
    RcGenError(rcgen::Error),
}

impl fmt::Display for MyTlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CanNotReadFile { file_name, err } => {
                write!(f, "Can not read file {}: {}", file_name, err)
            }
            Self::IoError(err) => write!(f, "I/O error: {}", err),
            Self::PemError(err) => write!(f, "Invalid PEM: {}", err),
            Self::X509Error(err) => write!(f, "Invalid X.509 content: {}", err),
            Self::Pkcs12Error(err) => write!(
                f,
                "Can not open the PKCS#12 content (a wrong password, or the content is damaged): {}",
                err
            ),
            Self::RustTlsError(err) => write!(f, "TLS error: {}", err),
            Self::NoPrivateKey => f.write_str("No private key found"),
            Self::EncryptedPrivateKey => f.write_str(
                "The private key is encrypted with a passphrase, and only a key without one can be used",
            ),
            Self::KeyMismatch => f.write_str("The private key does not match the certificate"),
            Self::NoCertificate => f.write_str("No certificate found"),
            Self::NotACrl => f.write_str("The provided file is not an X509 CRL"),
            Self::NoCryptoProvider => f.write_str(NO_CRYPTO_PROVIDER),
            Self::DangerousTlsIsNotEnabled => f.write_str(
                "accept_invalid_certificate=true requires the 'dangerous-tls' feature of the my-tls crate to be enabled",
            ),
            #[cfg(any(
                feature = "with-ring-crypto-providers",
                feature = "with-rust-crypto-providers"
            ))]
            Self::RcGenError(err) => write!(f, "Can not generate a certificate: {}", err),
        }
    }
}

impl std::error::Error for MyTlsError {}

/// What is wrong with PEM text: the reason only. Neither the line a PEM parser
/// stumbles on nor a header or a tag of a block is kept - in a private key that lost
/// its line breaks the whole key is one line, and in one with an empty line in it the
/// lines above that one are taken for headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PemError {
    /// There is no `-----BEGIN ...-----` ... `-----END ...-----` block in it.
    NoBlock,
    /// A block is opened by its `-----BEGIN ...-----` line and never closed by its
    /// `-----END ...-----` one. A key put into a setting as one line looks like this.
    MissingEndLine,
    /// A line starts with `-----BEGIN ` but is not a BEGIN line. A key put into a
    /// setting as one line can look like this too.
    InvalidBeginLine,
    /// The BEGIN and the END line of a block name different things, or nothing.
    MismatchedTags,
    /// A block has an empty line in it, and the lines above that one are not
    /// `name: value` headers.
    InvalidHeaders,
    /// What is between the BEGIN and the END line of a block is not base64.
    NotBase64,
    /// The text is not UTF-8.
    NotUtf8,
    /// The PEM parser refuses the text for another reason - a block is too large for it.
    Other,
}

impl fmt::Display for PemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoBlock => "there is no -----BEGIN ...----- ... -----END ...----- block in it",
            Self::MissingEndLine => {
                "a -----BEGIN ...----- line has no -----END ...----- line after it (has the text lost its line breaks?)"
            }
            Self::InvalidBeginLine => {
                "a line starts with -----BEGIN but is not a BEGIN line (has the text lost its line breaks?)"
            }
            Self::MismatchedTags => "the BEGIN and the END line of a block do not match",
            Self::InvalidHeaders => {
                "a block has an empty line in it, and the lines above it are not headers"
            }
            Self::NotBase64 => "the content of a block is not base64",
            Self::NotUtf8 => "the text is not UTF-8",
            Self::Other => "the PEM parser refuses the text (is a block of it too large?)",
        })
    }
}

impl std::error::Error for PemError {}

/// The `pem` crate parses certificates and CRLs.
impl From<pem::PemError> for PemError {
    fn from(err: pem::PemError) -> Self {
        match err {
            pem::PemError::MalformedFraming | pem::PemError::MissingData => Self::NoBlock,
            pem::PemError::MissingBeginTag
            | pem::PemError::MissingEndTag
            | pem::PemError::MismatchedTags(_, _) => Self::MismatchedTags,
            pem::PemError::InvalidHeader(_) => Self::InvalidHeaders,
            pem::PemError::InvalidData(_) => Self::NotBase64,
            pem::PemError::NotUtf8(_) => Self::NotUtf8,
        }
    }
}

/// `rustls-pki-types` parses private keys and the certificates that go with them.
impl From<rustls_pki_types::pem::Error> for PemError {
    fn from(err: rustls_pki_types::pem::Error) -> Self {
        use rustls_pki_types::pem::Error;

        match err {
            Error::MissingSectionEnd { .. } => Self::MissingEndLine,
            Error::IllegalSectionStart { .. } => Self::InvalidBeginLine,
            Error::Base64Decode(_) => Self::NotBase64,
            Error::NoItemsFound => Self::NoBlock,
            _ => Self::Other,
        }
    }
}

impl From<PemError> for MyTlsError {
    fn from(err: PemError) -> Self {
        Self::PemError(err)
    }
}

impl From<pem::PemError> for MyTlsError {
    fn from(err: pem::PemError) -> Self {
        Self::PemError(err.into())
    }
}

impl From<rustls_pki_types::pem::Error> for MyTlsError {
    fn from(err: rustls_pki_types::pem::Error) -> Self {
        Self::PemError(err.into())
    }
}

impl From<std::io::Error> for MyTlsError {
    fn from(err: std::io::Error) -> Self {
        Self::IoError(err)
    }
}

impl From<tokio_rustls::rustls::Error> for MyTlsError {
    fn from(err: tokio_rustls::rustls::Error) -> Self {
        Self::RustTlsError(err)
    }
}

impl From<x509_parser::error::X509Error> for MyTlsError {
    fn from(err: x509_parser::error::X509Error) -> Self {
        Self::X509Error(err)
    }
}

/// What the `from_der` parsers of x509-parser return.
impl From<x509_parser::nom::Err<x509_parser::error::X509Error>> for MyTlsError {
    fn from(err: x509_parser::nom::Err<x509_parser::error::X509Error>) -> Self {
        Self::X509Error(err.into())
    }
}

impl From<p12_keystore::error::Error> for MyTlsError {
    fn from(err: p12_keystore::error::Error) -> Self {
        Self::Pkcs12Error(err)
    }
}

#[cfg(any(
    feature = "with-ring-crypto-providers",
    feature = "with-rust-crypto-providers"
))]
impl From<rcgen::Error> for MyTlsError {
    fn from(err: rcgen::Error) -> Self {
        Self::RcGenError(err)
    }
}
