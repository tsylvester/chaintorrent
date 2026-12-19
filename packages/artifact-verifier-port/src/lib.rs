//! Family-port package for fail-closed pre-execution verification of signed native executable and installer artifacts across process boundaries.
//!
//! Owns the closed `ArtifactVerifierIdentifier` member identifier (`sigstore`, `authenticode`, `apple_notarization`), signed-artifact bundle and provenance form descriptors, member declarations, and concrete-independent `ArtifactVerifierDisposition` and `ArtifactVerifierRefusalDetail` failure classifications with thread-safe `ArtifactVerifierError` carrying opaque member sources and single-use input recovery (`SI-04`, `IC-02`, `XA-04`, `XA-08`, `S30`).
//! Exposes the dynamically dispatchable `Send`-future `IArtifactVerifierPort` trait verifying native executable and installer signatures fail-closed before execution without leaking concrete or adapter types, the artifact-verifier trust-policy, signer-policy, and signature-bundle form acceptance function (`IC-05`), the single `artifact-verifier-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IArtifactVerifierPort` substitute simulating valid, revoked, and forged artifacts over `boundary-wrappers` and `protocol-products`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
