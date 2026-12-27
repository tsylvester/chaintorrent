//! Reversible `.npmrc` registry-redirect process-boundary adapter package implementing `redirect-port` over `boundary-wrappers`, `protocol-products`, `filesystem-port`, `idempotency-store-port`, `serde_json`, `subtle`, `tokio`, `tracing`, and `zeroize`.
//!
//! Owns holder-scoped `.npmrc` target bounds, loopback port bounds, backup-policy and scoped/private passthrough registry limits, and call-deadline configuration admission narrowing untrusted JSON documents for `RedirectIdentifier::Npm`, the static `RedirectMemberDeclaration` (`Compensable` finality, `RedirectInnerSelectionPosture::None`, cohesive `BackupAndApply`, `CompensateRestore`, and `FinalizeRedirect`), and the uniquely owned thread-safe `NpmRedirectError` preserving inner `FilesystemError` and `IdempotencyStoreError` unchanged and recovering unconsumed single-use presence nonces by move (`XA-01`, `SI-07`, `IC-06`, `XA-04`).
//! Exposes the `Send`-future `IRedirectPort` adapter (`invoke` and `observe_settlement`) over a private `.npmrc` parser and writer, `filesystem-port/call`, and `idempotency-store-port/call` with compensable backup and restore, zero secret `_authToken` leakage, and direct secret-free `tracing` spans and outcome events (zero measured durations), verified against `redirect-port` `test-support` producer, consumer, and port contract runners and `telemetry-capture` (`SI-07@v3`, `IC-06@v4`, `XA-03@v4`, `XA-04`, `RO-04`, `RO-05@v2`), and is imported in production code only by composition roots.

pub mod settings;

pub mod declaration;

pub mod error;

pub mod adapter;
