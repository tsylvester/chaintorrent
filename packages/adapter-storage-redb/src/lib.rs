//! Embedded `redb` crash-consistent transactional storage process-boundary adapter package implementing `storage-port` over `boundary-wrappers`, `canonical-codec`, `protocol-products`, `filesystem-port`, `redb`, and non-blocking runtime-agnostic `Send` futures.
//!
//! Owns holder-scoped `StorageRootIdentifier` set, database path, cache-size, and operational call-deadline configuration admission narrowing untrusted JSON documents for `StorageIdentifier::Redb` (`settings`), the static `StorageDeclaration` declaring holder-scoped `ST-02` store roots, additive `StorageSchemaVersion::V1` retention across 17 table schemas, and fixed inner `filesystem-port` selection (`declaration`), and the uniquely owned thread-safe `RedbStorageError` preserving inner `FilesystemError` causes and unconsumed `StorageUnconsumedInputs` by move while confining `redb` storage handles locally with zero vendor or runtime type leakage (`error`).
//! Exposes the `Send`-future `IStoragePort` adapter implementation (`adapter`) over private `redb` tables across all six `ST-02` store roots enforcing separate `PlaintextCas` vs. `CiphertextStore` budgets, `Obligated` vs. `Voluntary` holding retention, additive schema versioning with zero persisted errors (`XA-03@v2`), and secret-free direct `tracing` spans and structured events with zero measured durations (`RO-04`, `RO-05@v2`), verified against `storage-port` `test-support` producer, consumer, and deterministic port-contract runners using `telemetry-capture/capture` in `#[cfg(test)]`.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
