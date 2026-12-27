//! Loopback read-only npm registry process-boundary adapter package implementing `package-host-port` over `boundary-wrappers`, `protocol-products`, `hashing-port`, `storage-port`, `cas-port`, `serde_json`, `subtle`, `tokio`, and `tracing`.
//!
//! Owns loopback bind port, pre-parse request size ceiling, canonical registry host, client-evidence alias policy, and call-deadline configuration admission narrowing untrusted JSON documents for `PackageHostIdentifier::Npm`, the static `PackageHostMemberDeclaration` (`ReadOnlyResolutionAndCasServe`, `ZeroLocalMetadataStore`, `ReadOnlyNonIrreversible`, inner `hashing`, `storage`, and `cas` selections), and the uniquely owned thread-safe `NpmPackageHostError` preserving inner `HashingError`, `StorageError`, and `CasError` unchanged while recovering misrouted single-use wrappers by move (`XA-01`, `XA-02`, `XA-04@v2`, `PR-01`, `PR-02`, `PR-09`).
//! Exposes the `Send`-future `IPackageHostPort` adapter over a private loopback HTTP parser and listener, `hashing-port/call`, `storage-port/call`, and `cas-port/call` with fail-closed competing-root alias resolution (`PR-02`), portable canonical tarball URL packument synthesis without a local metadata store (`PR-09`), and direct secret-free `tracing` spans and structured outcome events (zero measured durations), verified against `package-host-port` `test-support` producer, consumer, and port contract runners with `concrete-hashing-ct-merkle`, `concrete-hashing-blake3-bao`, and `telemetry-capture` in `#[cfg(test)]` (`XA-01`, `XA-02`, `XA-04@v2`, `PR-01`, `PR-02`, `PR-09`, `RO-04`, `RO-05@v2`), and is imported in production code only by composition roots.

pub mod settings;

pub mod declaration;

pub mod error;

pub mod adapter;
