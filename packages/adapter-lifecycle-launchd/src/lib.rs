//! macOS `launchd` user and system operating-system service-lifecycle process-boundary adapter package implementing `lifecycle-port` over `boundary-wrappers`, `protocol-products`, `filesystem-port`, `idempotency-store-port`, `serde_json`, `subtle`, `tokio`, `tracing`, and `zeroize`.
//!
//! Owns holder-scoped `launchd` label namespace, plist and lock roots, supervisor deadline, and retry-backoff configuration admission narrowing untrusted JSON documents for `LifecycleIdentifier::Launchd`, the static `LifecycleMemberDeclaration` (`LifecycleHostPlatform::MacOs`, `LifecyclePrivilegeScope::SystemElevated` and `LifecyclePrivilegeScope::UserPersistent`, compensable and resumable finality modes), and the uniquely owned thread-safe `LaunchdLifecycleError` confining `launchd` supervisor errors locally, preserving inner `FilesystemError` and `IdempotencyStoreError` unchanged, and recovering unconsumed single-use lifecycle authorizations by move (`XA-01`, `SI-06@v2`, `IC-03@v2`, `XA-04`).
//! Exposes the `Send`-future `ILifecyclePort` adapter over private macOS `launchd` management, `filesystem-port/call`, and `idempotency-store-port/call` with single-instance lock custody, lease-fenced reconciliation, and direct secret-free `tracing` spans and outcome events (zero measured durations), verified against `lifecycle-port` `test-support` producer, consumer, and port contract runners and `telemetry-capture` (`XA-03@v2`, `XA-04`, `RO-04`, `RO-05@v2`), and is imported in production code only by composition roots.

pub mod settings;

pub mod declaration;

pub mod error;

pub mod adapter;
