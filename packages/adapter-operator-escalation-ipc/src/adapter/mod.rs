//! `Send`-future `IOperatorEscalationPort` (`escalate_incident`, `reconcile_incident`) adapter implementation over injected `idempotency-store-port/call` and `clock-port/call` enforcing key-deduplicated resumable unresolvable-lease and compensation-failure escalation alongside `operator-escalation-port` contract runners.
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`].
//! Also cross-references [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::call`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`operator_escalation_port::declaration`], [`operator_escalation_port::error`], [`operator_escalation_port::port`], [`operator_escalation_port::acceptance`], [`operator_escalation_port::call`], and [`operator_escalation_port::reconcile`].
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = " Also cross-references [`clock_port::port_substitute`], [`idempotency_store_port::port_substitute`], and [`operator_escalation_port::port_substitute`]."
)]
