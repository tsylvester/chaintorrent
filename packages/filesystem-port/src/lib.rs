//! Family-port package for principal-permissioned operating-system directories, file reads, atomic temp-then-rename writes, and lapsed-lease atomic-write reconciliation across process boundaries.
//!
//! Owns the closed `FilesystemIdentifier` member identifier, path, permission, and atomic-write form descriptors, and member declarations including `compensable` and `resumable` finality modes, together with concrete-independent `FilesystemDisposition` and `FilesystemRefusalDetail` failure classifications and thread-safe `FilesystemError` carrying opaque member sources and single-use input recovery.
//! Exposes the dynamically dispatchable `IFilesystemPort` trait for principal-permissioned directories, reads, and atomic temp-then-rename writes, the slot form and finality acceptance function, the single `filesystem-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes, the lapsed-lease reconciliation entrypoint over `idempotency-store-port` and `IFilesystemPort` staged temp paths and committed targets, and `test-support` producer, consumer, and port contract runners alongside an in-memory permission- and crash-simulating stateful `IFilesystemPort` substitute over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
