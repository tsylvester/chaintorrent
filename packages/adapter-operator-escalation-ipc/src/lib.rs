//! Local authenticated IPC operator-escalation process-boundary adapter package implementing `operator-escalation-port` over `boundary-wrappers`, `protocol-products`, `clock-port`, `idempotency-store-port`, and non-blocking `tokio` IPC execution.
//!
//! Owns escalation sink endpoint, pre-parse frame-bound, and operational call-deadline configuration admission narrowing untrusted JSON documents for `OperatorEscalationIdentifier::Ipc`, the static `OperatorEscalationMemberDeclaration` (`OperatorEscalationFinalityMode::Resumable`) declaring fixed inner `idempotency-store-port` and `clock-port` selections, and the uniquely owned secret-free thread-safe `IpcOperatorEscalationError` preserving inner `IdempotencyStoreError` and `ClockError` causes with closed `DegradedDependencyKind` and safe non-bypass `OperatorRecoveryAction` bindings while confining IPC transport failures with zero vendor or runtime type leakage.
//! Exposes the `Send`-future `IOperatorEscalationPort` adapter implementation (`escalate_incident` and `reconcile_incident`) over injected `idempotency-store-port/call` and `clock-port/call` enforcing key-deduplicated resumable unresolvable-lease and compensation-failure escalation (`XA-03`, `XA-04`, `RO-05`), verified against `operator-escalation-port` `test-support` producer, consumer, and port contract test runners.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
