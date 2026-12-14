//! Family-port package for checked-overflow payload stream encryption and decryption over aligned piece-group slices.
//!
//! Owns the closed `CipherIdentifier` member identifier (`aes_256_ctr`), `64`-bit initialization-vector concatenated with `64`-bit checked-overflow block-counter layout descriptors, `2^68` addressable-byte extent bounds, and static member declarations without concrete or vendor types on the port, together with concrete-independent `CipherDisposition` and `CipherRefusalDetail` failure classifications and thread-safe `CipherError` carrying opaque member sources and returning unconsumed single-use piece-group key wrappers by move on pre-effect refusal.
//! Exposes the cohesive dynamically dispatchable `ICipherPort` trait encrypting and decrypting aligned piece-group slices under checked counter overflow over `boundary-wrappers` and `protocol-products`, the cipher geometry-alignment and key-form acceptance function, the single `cipher-port` family call entrypoint, and `test-support` form generators and reusable producer and consumer contract runners.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
