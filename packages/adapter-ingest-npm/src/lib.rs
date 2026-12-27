//! Upstream npm tarball and `ECDSA P-256`/`P-384` release-attestation process-boundary adapter package implementing `ingest-port` over `boundary-wrappers`, `protocol-products`, `package-host-port`, `hashing-port`, `signature-port`, `http`, `http-body-util`, `hyper`, `hyper-util`, `rustls`, `rustls-pki-types`, `serde_json`, `sha2`, `subtle`, `tokio`, `tokio-rustls`, and `tracing`.
//!
//! Owns upstream registry URL, tarball size ceiling, `IngestCallBudget` deadline and retry bounds, and attestation-scheme policy configuration admission narrowing untrusted JSON documents for `IngestIdentifier::Npm`, the static `IngestMemberDeclaration` (`ReadOnlyNonIrreversible`, `ZeroMaintainerCommitmentNoPublisherGrant`, inner `hashing` and `signature` selections), and the uniquely owned thread-safe `NpmIngestError` confining HTTP/TLS vendor handles locally while preserving inner `HashingError` and `SignatureError` unchanged and returning unconsumed single-use wrappers by move (`XA-01`, `XA-04`, `FF-01`, `PC-02`, `LC08`, `S30`).
//! Exposes the `Send`-future `IIngestPort` adapter over a private `0-RTT`-rejecting WebPKI TLS 1.3 `rustls` HTTP client, `hashing-port/call` (`CT-MERKLE-512-4K-V1`), and `signature-port/call` (`ECDSA P-256`/`P-384` `LC08`) with direct secret-free `tracing` spans and structured outcome events (zero measured durations), verified against `ingest-port` `test-support` producer, consumer, and port contract runners with `concrete-hashing-ct-merkle`, `concrete-signature-p256`, and `telemetry-capture` in `#[cfg(test)]` (`XA-01`, `XA-04`, `XA-11`, `FF-01`, `PC-02`, `LC08`, `S30`, `RO-04`, `RO-05@v2`), and is imported in production code only by composition roots.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
