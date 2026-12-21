//! Family-port package for `CT-CLAIM-VOUCHER-V1` claim-verifier boundary interactions across outside-service attestors (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`; zero `reconcile`, with `test-support` stateful `port_substitute`).
//!
//! Owns the closed `ClaimVerifierIdentifier` member identifier (`attestor`), `CT-CLAIM-VOUCHER-V1` voucher forms, explicit `VoucherNonce` deduplication identity (`X33`), revocable `VerifierKeys`, `XA-11` TLS 1.3 profile descriptors, member declarations, and concrete-independent `ClaimVerifierDisposition` and `ClaimVerifierRefusalDetail` failure classifications with thread-safe `ClaimVerifierError` carrying opaque member sources (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-04`, `XA-11`, `X33`).
//!
//! Exposes the dynamically dispatchable `Send`-future `IClaimVerifierPort` trait requesting `CT-CLAIM-VOUCHER-V1` vouchers, querying active `VerifierKeys`, and verifying `ML-DSA-87` + `Base` dual signatures without leaking concrete or adapter types, the claim-verifier voucher-version, `VoucherNonce` (`X33`), key-status, and `XA-11` TLS acceptance function (`IC-05`), the single `claim-verifier-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IClaimVerifierPort` substitute simulating key rotation, revoked keys, and `VoucherNonce` replay over `boundary-wrappers` and `protocol-products`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
