//! Family-port package for bounded upstream tarball fetch and signed `ECDSA P-256` release-attestation intake across outside-service process boundaries.
//!
//! Owns the closed `IngestIdentifier` member identifier (`npm`), upstream tarball and `ECDSA P-256` release-attestation intake form descriptors built over `package-host-port/declaration` namespace and package-name identifiers, member declarations, and concrete-independent `IngestDisposition` and `IngestRefusalDetail` failure classifications with thread-safe `IngestError` carrying opaque member sources and single-use input recovery (`FF-01`, `PC-02`, `XA-04`, `LC08`, `S30`).
//! Exposes the dynamically dispatchable `Send`-future `IIngestPort` trait fetching upstream tarballs and signed release attestations under declared size and deadline bounds without leaking concrete or adapter types, the ingest namespace, attestation-scheme, and deadline-bound acceptance function (`IC-05`), the single `ingest-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IIngestPort` substitute simulating upstream outages, corrupted tarballs, and `ECDSA P-256` attestations over `boundary-wrappers`, `protocol-products`, and `package-host-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
