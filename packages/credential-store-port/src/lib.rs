//! Family-port package for holder-scoped operating-system native keystore wrapping-key custody, compensable and resumable wrapping-key rotation and retirement, and lapsed-lease keystore reconciliation across process boundaries.
//!
//! Owns the closed `CredentialStoreIdentifier` member identifier (`macos_keychain`, `windows_dpapi`, `linux_secret_service`), holder-scoped wrapping-key slot form descriptors, member declarations including `compensable` and `resumable` finality modes, and concrete-independent `CredentialStoreDisposition` and `CredentialStoreRefusalDetail` failure classifications with thread-safe `CredentialStoreError` carrying opaque member sources and returning unconsumed secret and single-use wrappers on pre-effect refusal (`IW-04`, `CR-07`, `XA-04`).
//! Exposes the dynamically dispatchable `Send`-future `ICredentialStorePort` trait for holder-scoped OS wrapping-key storage, load, rotation, and retirement without leaking concrete or adapter types, the credential-store holder-scope, wrapping-key form, and finality acceptance function (`IC-05`), the single `credential-store-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes, the lapsed-lease wrapping-key rotation and retirement reconciliation entrypoint over `idempotency-store-port` and `ICredentialStorePort` (`XA-03`), and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `ICredentialStorePort` substitute simulating locked keychains and key rotation over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
