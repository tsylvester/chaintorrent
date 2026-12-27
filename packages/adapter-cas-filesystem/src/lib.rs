//! Atomic temp-then-rename `bytes64` `CT-MERKLE-512-4K-V1` plaintext tarball content-addressed storage process-boundary adapter package implementing `cas-port` over `boundary-wrappers`, `protocol-products`, `filesystem-port`, `idempotency-store-port`, `hashing-port`, `storage-port`, `serde_json`, `subtle`, `tokio`, and `tracing`.
//!
//! Owns holder-scoped plaintext CAS root, quota and eviction policy, tarball size ceiling, and call-deadline configuration admission narrowing untrusted JSON documents for `CasIdentifier::Filesystem`, the static `CasMemberDeclaration` (`ZeroSymlinks`, `IndependentFromSeedHostObligations`, `LocalRetainedZeroRemoteZeroAuth`, compensable and resumable finality modes), and the uniquely owned thread-safe `FilesystemCasError` preserving inner `FilesystemError`, `IdempotencyStoreError`, `HashingError`, and `StorageError` unchanged while recovering unconsumed single-use CAS tickets by move (`XA-01`, `PR-04`, `PR-05`, `PR-06`, `XA-04`).
//! Exposes the `Send`-future `ICasPort` adapter over `filesystem-port/call`, `idempotency-store-port/call`, `hashing-port/call`, and `storage-port/call` with atomic temp-then-rename verified `CT-MERKLE-512-4K-V1` commits, live-project pinning, zero-symlink enforcement, immediate zero-network hit serving, lease-fenced reconciliation, and direct secret-free `tracing` spans and structured outcome events (zero measured durations), verified against `cas-port` `test-support` producer, consumer, and port contract runners with `concrete-hashing-ct-merkle` and `telemetry-capture` in `#[cfg(test)]` (`PR-04`, `PR-05`, `PR-06`, `XA-03@v3`, `XA-04`, `RO-04`, `RO-05@v2`), and is imported in production code only by composition roots.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
