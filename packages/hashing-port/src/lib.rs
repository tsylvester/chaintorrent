//! Concrete-independent byte-only family-port package for verified-streaming Merkle commitments, slice and custody-challenge verification, raw `bytes64` digests, and extendable-output (`XOF`) derivation.
//!
//! Owns the closed `HashingIdentifier` member identifier, Option C1 universal `CT-MERKLE-512-4K-V1` and classical `BLAKE3`/`Bao` commitment, verified-streaming slice and custody-challenge, raw `bytes64` digest, and extendable-output `XOF` form descriptors and static member declarations without concrete sponge or algorithm pinning on the port, together with concrete-independent `HashingDisposition` and `HashingRefusalDetail` failure classifications and thread-safe `HashingError` carrying opaque member sources.
//! Exposes the cohesive dynamically dispatchable `IHashingPort` trait over `boundary-wrappers` and `protocol-products` Merkle commitment products, raw `bytes64` digest products, and extendable-output `XOF` products, the slot form and plaintext-root disclosure-mode acceptance function, the single `hashing-port` family call entrypoint, and `test-support` form generators and reusable producer and consumer contract runners.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
