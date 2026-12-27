//! Thread-safe uniquely owned `BaseChainError` over [`crate::settings`], [`crate::service_declaration`], [`clock_port::declaration`], [`clock_port::error`], [`hashing_port::error`], [`signature_port::error`], [`envelope_port::error`], [`proof_port::error`], [`chain_port::declaration`], and [`chain_port::error`].
//!
//! Confines `alloy` JSON-RPC/ABI errors and `rustls` TLS transport handles locally without leaking vendor or runtime types across the package boundary, while preserving inner family-port errors unchanged with unconsumed single-use recovery.
//!
//! Requirements:
//! - `XA-04`
//! - `XA-10@v3`
//! - `XA-11@v2`
//!
//! Architectural surface:
//! - Uniquely owned thread-safe `BaseChainError` (`Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secrets) classifying TLS 1.3 handshake or `0-RTT` policy refusals (`XA-11@v2`), JSON-RPC transport and retry-exhaustion failures (`XA-10@v3`), ABI/archive decode refusals, access-scope or receipt-form refusals, and inner port failures over [`clock_port::error`] (with [`clock_port::declaration`]), [`hashing_port::error`], [`signature_port::error`], [`envelope_port::error`], and [`proof_port::error`].
//! - Preserves inner family-port errors unchanged via `std::error::Error::source` for typed reference downcasting, maps failures into `ChainError` dispositions via `ChainError::from_member_source` over [`chain_port::error`] and [`chain_port::declaration`] without aliasing `ServiceDeclarationRefusal` from [`crate::service_declaration`], and keeps single-use inputs unconsumed on pre-effect refusals.
//! - `#[cfg(any(test, feature = "test-support"))]` builders for `BaseChainError` variants and inner-cause fixtures.
