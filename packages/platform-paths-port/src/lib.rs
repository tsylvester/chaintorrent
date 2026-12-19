//! Family-port package for holder-scoped operating-system default directory discovery across all six `ST-02` repointable store roots over process boundaries.
//!
//! Owns the closed `PlatformPathsIdentifier` member identifier (`linux`, `macos`, `windows`), form descriptors for all six `ST-02` store roots (configuration directory, plaintext CAS root, owned ciphertext store root, job store, logs and metrics, and temporary directory), member declarations, and concrete-independent `PlatformPathsDisposition` and `PlatformPathsRefusalDetail` failure classifications with thread-safe `PlatformPathsError` carrying opaque member sources (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
//! Exposes the dynamically dispatchable `Send`-future `IPlatformPathsPort` trait discovering holder-scoped OS defaults across all six store roots without leaking concrete or adapter types, the OS-target and store-root slot form acceptance function (`IC-05`), the single `platform-paths-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IPlatformPathsPort` substitute across `linux`, `macos`, and `windows` roots over `boundary-wrappers` and `protocol-products`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
