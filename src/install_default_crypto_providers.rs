/// Installs this crate's rustls [`CryptoProvider`] as the process-wide default.
///
/// Idempotent: the first caller wins and every later call is a no-op, so it is
/// safe to call from library code on every entry point.
///
/// Which provider gets installed depends on the enabled feature:
///
/// * `with-ring-crypto-providers` — ring. Battle-tested, but its build compiles
///   bundled C, so a C toolchain is required, and it has no post-quantum key
///   exchange.
/// * `with-rust-crypto-providers` — graviola. No C anywhere and it prefers the
///   post-quantum `X25519MLKEM768`, but it is limited to x86_64/aarch64 and far
///   less widely deployed. On a CPU without the instructions it needs - Cargo.toml
///   lists them - it panics, not here but at the first use.
///
/// Enabling both (as `--all-features` does) is allowed and picks ring, so the
/// safer implementation wins by default. With neither feature this function does
/// not exist at all and the consumer installs a provider of its own choosing.
///
/// [`CryptoProvider`]: crate::tokio_rustls::rustls::crypto::CryptoProvider
// rustls 0.23.48 deprecates the ring provider for one reason: it has no post-quantum key
// exchange. That is a known trade-off of this feature, described above and in Cargo.toml.
#[cfg(feature = "with-ring-crypto-providers")]
#[allow(deprecated)]
pub fn install_default_crypto_providers() {
    let _ = crate::tokio_rustls::rustls::crypto::ring::default_provider().install_default();
}

/// See the `with-ring-crypto-providers` variant of this function for the docs;
/// this is the pure-Rust build of it.
#[cfg(all(
    feature = "with-rust-crypto-providers",
    not(feature = "with-ring-crypto-providers")
))]
pub fn install_default_crypto_providers() {
    let _ = rustls_graviola::default_provider().install_default();
}
