//! Operating-system filesystem process-boundary adapter package implementing `filesystem-port` over `boundary-wrappers`, `protocol-products`, and non-blocking `tokio` execution.
//!
//! Owns holder-scoped `FilesystemHolderScope` root-directory, operational call-deadline, and max-I/O configuration admission narrowing untrusted JSON documents for `FilesystemIdentifier::Os`, the static `FilesystemDeclaration` across all ten holder scopes, five path forms, and `compensable`/`resumable` finality modes with zero `idempotency-store-port` inner selection, and the uniquely owned thread-safe `OsFilesystemError` preserving unconsumed single-use and custody-secret wrappers while confining OS I/O and permission failures with zero vendor or runtime type leakage.
//! Exposes the `Send`-future `IFilesystemPort` adapter implementation over zero-symlink principal-permissioned directories (`SI-05`) and same-volume `{holder_root}/tmp/` `.tmp`/`.bak` atomic temp-then-rename commits (`PR-04`) supporting `Fresh` and `ResumeByKey` envelopes, verified against `filesystem-port` `test-support` producer, consumer, and port contract test runners.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
