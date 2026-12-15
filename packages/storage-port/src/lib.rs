//! Family-port package for local embedded crash-consistent transactional storage across process boundaries.
//!
//! Owns the closed `StorageIdentifier` member identifier, additive-versioned table, transaction, and checkpoint form descriptors and member declarations with zero vendor leakage, and concrete-independent `StorageDisposition` and `StorageRefusalDetail` failure classifications with thread-safe `StorageError` carrying opaque member sources.
//! Exposes the dynamically dispatchable `IStoragePort` trait for crash-consistent tables, transactions, and checkpoints, the storage table-schema and transaction form acceptance function, the single `storage-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a stateful transactional in-memory `IStoragePort` substitute simulating crash rollback and conflict refusals over `boundary-wrappers` and `protocol-products`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
