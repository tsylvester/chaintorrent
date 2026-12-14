//! Family-port package for driven operator escalation of unresolvable lapsed saga records and compensation failures across process boundaries.
//!
//! Owns the closed `OperatorEscalationIdentifier` member identifier, unresolvable-lease and compensation-alert form descriptors, and member declarations with `resumable` finality mode, together with concrete-independent `OperatorEscalationDisposition` and `OperatorEscalationRefusalDetail` secret-free failure classifications and thread-safe `OperatorEscalationError` carrying opaque member sources.
//! Exposes the dynamically dispatchable `IOperatorEscalationPort` trait surfacing unresolvable lapsed records and compensation failures from the background completer, the slot form acceptance function, the single `operator-escalation-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes, the lapsed-lease reconciliation entrypoint over `idempotency-store-port` and `IOperatorEscalationPort`, and `test-support` producer, consumer, and port contract runners alongside a stateful in-memory `IOperatorEscalationPort` substitute recording escalated incidents over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
pub mod reconcile;
