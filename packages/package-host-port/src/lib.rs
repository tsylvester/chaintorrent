//! Family-port package for the loopback npm registry protocol, fail-closed client-evidence alias resolution, and portable zero-metadata-store packument synthesis across process boundaries.
//!
//! Owns the closed `PackageHostIdentifier` member identifier (`npm`), namespace and package-name identifier forms, pre-parse request size ceilings, client-evidence alias (`PR-02`) and portable packument (`PR-09`) form descriptors, member declarations, and concrete-independent `PackageHostDisposition` and `PackageHostRefusalDetail` failure classifications (including fail-closed competing-root refusal) with thread-safe `PackageHostError` carrying opaque member sources (`XA-01`, `XA-02`, `XA-04`, `PR-01`, `PR-02`, `PR-09`).
//! Exposes the dynamically dispatchable `Send`-future `IPackageHostPort` trait serving loopback npm registry requests, fail-closed `PR-02` alias lookup, and zero-metadata-store `PR-09` packument synthesis without leaking concrete or adapter types, the package-host namespace, pre-parse ceiling, and evidence-policy acceptance function (`IC-05`), the single `package-host-port` family call entrypoint, and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IPackageHostPort` substitute simulating competing roots and offline packument synthesis over `boundary-wrappers` and `protocol-products`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
