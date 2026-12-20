//! Family-port package for reversible package-manager registry redirects with idempotent configuration backup, compensating restore, finalizer support, and lapsed-lease reconciliation across process boundaries.
//!
//! Owns the closed `RedirectIdentifier` member identifier (`npm`), redirect scope (`user`, `project`, `workspace`, `proxy`, `custom-registry`) and backup-snapshot form descriptors, member declarations including `compensable` finality mode, and concrete-independent `RedirectDisposition` and `RedirectRefusalDetail` failure classifications with thread-safe `RedirectError` carrying opaque member sources and single-use input recovery on pre-effect refusal (`SI-07`, `IC-06`, `XA-04`).
//! Exposes the dynamically dispatchable `Send`-future `IRedirectPort` trait for idempotent config backup, registry redirect apply, compensating restore, and finalizer without leaking concrete or adapter types, the redirect scope, backup-policy, and `compensable` finality acceptance function (`IC-05`), the single `redirect-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes, the lapsed-lease redirect backup/restore reconciliation entrypoint over `idempotency-store-port` and `IRedirectPort` (`XA-03`), and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IRedirectPort` substitute simulating config drift and compensating rollback over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
