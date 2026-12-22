//! Uniquely owned secret-free thread-safe `IpcOperatorEscalationError` confining IPC transport failures while preserving inner `IdempotencyStoreError` and `ClockError` causes with closed `DegradedDependencyKind` and safe `OperatorRecoveryAction` bindings.
//!
//! Cross-references [`crate::declaration`], [`clock_port::declaration`], [`clock_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`operator_escalation_port::declaration`], and [`operator_escalation_port::error`].
