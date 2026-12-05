//! Rustls initialization extracted from ADK-Rust's `adk-core/src/lib.rs`.

/// Install a default crypto provider before opening a TLS WebSocket.
pub fn ensure_crypto_provider() {
    static CRYPTO_INIT: std::sync::Once = std::sync::Once::new();
    CRYPTO_INIT.call_once(|| {
        // Leave a provider already installed by the process owner in place.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}
