//! Family-port package for strength-ordered publisher authority proof verification across outside-service Sigstore provenance and maintainer OAuth boundaries (`PC-01`, `PC-02`, `PC-03`; zero `reconcile`, with `test-support` stateful `port_substitute`).
//!
//! Owns the closed `PublisherProofIdentifier` member identifier (`provenance`, `maintainer_oauth`), strength-ordered Sigstore and OAuth proof forms, member declarations, and concrete-independent `PublisherProofDisposition` and `PublisherProofRefusalDetail` failure classifications with thread-safe `PublisherProofError` carrying opaque member sources (`PC-01`, `PC-02`, `PC-03`, `XA-04`).
//!
//! Exposes the dynamically dispatchable `Send`-future `IPublisherProofPort` trait verifying strength-ordered publisher authority proofs without leaking concrete or adapter types, the publisher-proof strength-class and evidence form acceptance function (`IC-05`), the single `publisher-proof-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IPublisherProofPort` substitute simulating provenance and OAuth proofs and revocations over `boundary-wrappers` and `protocol-products`.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
