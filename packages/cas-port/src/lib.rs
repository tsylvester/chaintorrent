//! Family-port package for atomic `bytes64` `CT-MERKLE-512-4K-V1` plaintext tarball content-addressed storage, live-project pinning, quota and zero-symlink enforcement, and lapsed-lease commit reconciliation across process boundaries.
//!
//! Owns the closed `CasIdentifier` member identifier (`filesystem`), `bytes64` `CT-MERKLE-512-4K-V1` root, pin, quota, and zero-symlink form descriptors, member declarations including `compensable` and `resumable` finality modes, and concrete-independent `CasDisposition` and `CasRefusalDetail` failure classifications with thread-safe `CasError` carrying opaque member sources and single-use input recovery on pre-effect refusal (`PR-04`, `PR-05`, `PR-06`, `XA-04`).
//! Exposes the dynamically dispatchable `Send`-future `ICasPort` trait for verified atomic plaintext tarball commit, immediate hit serve, live-project pinning, quota and eviction checks, and zero-symlink enforcement without leaking concrete or adapter types, the CAS commitment-scheme, quota, zero-symlink, and finality acceptance function (`IC-05`), the single `cas-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes, the lapsed-lease atomic CAS commit and pin reconciliation entrypoint over `idempotency-store-port` and `ICasPort` (`XA-03`), and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `ICasPort` substitute simulating root mismatch, quota pressure and eviction, and symlink rejection over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
