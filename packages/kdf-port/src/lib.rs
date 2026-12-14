//! Family-port package for domain-separated off-chain key derivation and dual-PRF combiner operations returning secret-wrapped derived key products.
//!
//! Owns the closed `KdfIdentifier` member identifier, domain-separated derivation and dual-PRF combiner form descriptors and static member declarations for `KMAC256` and classical `BLAKE3` derivation forms without concrete or vendor types on the port, together with concrete-independent `KdfDisposition` and `KdfRefusalDetail` failure classifications and thread-safe `KdfError` carrying opaque member sources and returning unconsumed single-use secret inputs on refusal.
//! Exposes the cohesive dynamically dispatchable `IKdfPort` trait over `boundary-wrappers` and `protocol-products` returning secret-wrapped derived key products, the KDF slot form and output-width acceptance function, the single `kdf-port` family call entrypoint, and `test-support` form generators and reusable producer and consumer contract runners.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;
