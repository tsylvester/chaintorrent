//! Linux Secret Service holder-scoped operating-system credential-store process-boundary adapter package implementing `credential-store-port` over `boundary-wrappers`, `protocol-products`, `idempotency-store-port`, `serde_json`, `subtle`, `tokio`, `tracing`, and `zeroize`.
//!
//! Owns holder-scoped `CredentialStoreHolderScope`, Linux Secret Service D-Bus/keyring collection namespace, and call-deadline configuration admission narrowing untrusted JSON documents for `CredentialStoreIdentifier::LinuxSecretService`, the static `CredentialStoreDeclaration` (`ZeroInnerFamilySelections`, compensable and resumable finality modes), and the uniquely owned thread-safe `LinuxSecretServiceError` confining D-Bus and keyring handles and errors locally, preserving inner `IdempotencyStoreError` unchanged, and recovering unconsumed single-use wrapping keys by move (`XA-01`, `IW-04`, `CR-07`, `XA-04@v2`).
//! Exposes the `Send`-future `ICredentialStorePort` adapter over private Linux Secret Service storage and `idempotency-store-port/call` with lease-fenced custody, distinct rotation and retirement slots (`IW-04`), zeroized `SecretWrapper` output (`CR-07`), non-secret `inspect_slot`, and direct secret-free `tracing` spans and outcome events (zero measured durations), verified against `credential-store-port` `test-support` producer, consumer, and port contract runners and `telemetry-capture` (`XA-03@v2`, `XA-04@v2`, `RO-04`, `RO-05@v2`), and is imported in production code only by composition roots.

pub mod settings;

pub mod declaration;

pub mod error;

pub mod adapter;
