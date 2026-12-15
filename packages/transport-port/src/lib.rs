//! Family-port package for swarm object transport across process boundaries.
//!
//! Owns the closed `TransportIdentifier` member identifier, `bytes64`-root-to-`protocol-products/swarm_locators` translation products, independent ciphertext and per-parameter-set header-sidecar swarm transfer envelopes, streaming-Merkle-verified piece output products with zero engine handle shared with `discovery-port`, and concrete-independent `TransportDisposition` and `TransportRefusalDetail` failure classifications with thread-safe `TransportError` carrying opaque member sources.
//! Exposes the dynamically dispatchable `ITransportPort` trait exchanging locator products, peer-address products, and streaming-Merkle-verified piece payloads, the transport locator-form and commitment-scheme acceptance function, the single `transport-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `ITransportPort` substitute simulating peer transfers, corrupted pieces, and disconnects over `boundary-wrappers` and `protocol-products`.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
