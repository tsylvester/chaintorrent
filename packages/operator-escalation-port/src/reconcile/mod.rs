//! Lapsed-lease `resumable` operator-escalation reconciliation entrypoint querying and completing durable lease-fenced escalation records over [`idempotency_store_port::call`] and `IOperatorEscalationPort`.
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and durable idempotency-store declarations, errors, port boundary types, acceptance checks, and call surfaces in [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`].
//! Also cross-references upstream custody wrappers and idempotency primitives in [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`], alongside deployment-identity, Merkle-commitment, key-commitment, credential-form, and explicit-nonce intent and voucher product forms in [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`].
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = " Also cross-references the stateful idempotency-store substitute in [`idempotency_store_port::port_substitute`]."
)]
