//! Family-port package for authenticated at-rest secret-custody encryption and deterministic material erasure on claim or expiry across process boundaries.
//!
//! Owns the closed `AtRestCipherIdentifier` member identifier, authenticated secret-custody ciphertext form descriptors and member declarations, and concrete-independent `AtRestCipherDisposition` and `AtRestCipherRefusalDetail` failure classifications with thread-safe `AtRestCipherError` returning unconsumed secret and single-use wrappers.
//! Exposes the dynamically dispatchable `IAtRestCipherPort` trait encrypting secret-wrapped custody encodings at rest and erasing material on claim or expiry, the slot form acceptance function, the single `at-rest-cipher-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IAtRestCipherPort` substitute tracking active and erased ciphertexts over `boundary-wrappers` and `protocol-products`.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
