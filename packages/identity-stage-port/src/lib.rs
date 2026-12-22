//! Write-path irreversible in-process application stage family-port package for account identity binding, `ML-DSA-87` `pq_key_commitment` rotation (`X33`), `Q17g` pairing coordination, device admission, rescoping, and revocation, revoked-device local purge (`EC-04`), and lapsed-lease identity lifecycle reconciliation (`+ reconcile`, zero `port_substitute`).
//!
//! Owns the closed `IdentityStageIdentifier` member identifier (`account_lifecycle`), identity binding, `ML-DSA-87` `pq_key_commitment` rotation (`X33`), `Q17g` pairing coordination, device admission, rescoping, and revocation, and local purge form descriptors (`IW-01` to `IW-07`, `EC-04`, `LC-13`), static member declarations with `compensable`, `terminal`, and `resumable` finality modes, and concrete-independent `IdentityStageDisposition` and `IdentityStageRefusalDetail` failure classifications with thread-safe `IdentityStageError` carrying opaque member sources and returning unconsumed single-use identity and pairing inputs by move on pre-effect refusal (`IW-01` to `IW-07`, `EC-04`, `XA-04`, `X33`).
//!
//! Exposes the dynamically dispatchable `Send`-future `IIdentityStagePort` trait executing account binding, `ML-DSA-87` commitment rotation, `Q17g` pairing coordination, device admission, rescoping, and revocation, and revoked-device local purge without leaking concrete or adapter types, the identity-stage scheme, `ML-DSA-87` rotation guard (`X33`), device-role, and finality acceptance function (`IC-05`), the single `identity-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes with `test-support` producer and consumer contract runners, and the lapsed-lease identity binding, rotation, and revocation reconciliation entrypoint over `idempotency-store-port` and `IIdentityStagePort` (`XA-03`) over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;
