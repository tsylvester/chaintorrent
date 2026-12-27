//! Windows Defender Firewall consented reversible host firewall process-boundary adapter package implementing `firewall-port` over `boundary-wrappers`, `protocol-products`, `idempotency-store-port`, `serde_json`, `subtle`, `tokio`, `tracing`, and `zeroize`.
//!
//! Owns holder-scoped Windows Defender Firewall rule-label prefix, listening port-range envelope, consent policy, and call-deadline configuration admission narrowing untrusted JSON documents for `FirewallIdentifier::Windows`, the static `FirewallMemberDeclaration` (compensable and resumable finality modes, mandatory single-use presence relation), and the uniquely owned thread-safe `WindowsFirewallError` confining Windows Defender Firewall handles and errors locally, preserving inner `IdempotencyStoreError` unchanged, and recovering unconsumed single-use `FirewallPresenceNonce` values by move (`XA-01`, `SI-19`, `ST-06`, `XA-04@v2`).
//! Exposes the `Send`-future `IFirewallPort` adapter over private Windows Defender Firewall rule management and `idempotency-store-port/call` with consented reversible apply, query, compensate, and finalize operations, lease-fenced reconciliation, and direct secret-free `tracing` spans and outcome events (zero measured durations), verified against `firewall-port` `test-support` producer, consumer, and port contract runners and `telemetry-capture` (`SI-19`, `ST-06`, `XA-03@v2`, `XA-04@v2`, `RO-04`, `RO-05@v2`), and is imported in production code only by composition roots.

pub mod settings;

pub mod declaration;

pub mod error;

pub mod adapter;
