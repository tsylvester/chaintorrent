//! Secret-free additive-versioned JSON settings backup, export, and validated import enforcing pre-parse byte ceilings, narrowing untrusted JSON values on entry, rendering typed identifiers solely at document boundaries via `name()`, refusing embedded secrets or forbidden settings, and admitting decoded snapshots through settings admission.
//!
//! Dependencies:
//! - [`crate::declaration`]
//! - [`crate::error`]
//! - [`crate::admission`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::key_commitment`]
//! - [`protocol_products::intent_and_voucher_forms`]
//! - [`protocol_products::compatibility_suite`]
