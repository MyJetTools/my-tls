/// Installs ring as the process-wide default rustls [`CryptoProvider`].
///
/// Idempotent: the first caller wins and every later call is a no-op, so it is
/// safe to call from library code on every entry point.
///
/// Only compiled with the `with-ring-crypto-providers` feature — that feature is what
/// links ring (and its bundled C/assembly build) into the dependency graph.
/// Without it the consumer installs a provider of its own choosing instead.
///
/// [`CryptoProvider`]: crate::tokio_rustls::rustls::crypto::CryptoProvider
pub fn install_default_crypto_providers() {
    let _ = crate::tokio_rustls::rustls::crypto::ring::default_provider().install_default();
}
