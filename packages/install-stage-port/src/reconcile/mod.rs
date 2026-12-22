//! Lapsed-lease install, update, and uninstall saga reconciliation entrypoint over `idempotency-store-port` and `IInstallStagePort` (`XA-03`, `SI-06`, `SI-08`, `SI-14` to `SI-18`, `IC-03`, `IC-06`, `IC-07`).
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//! Also cross-references [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`].
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references the stateful idempotency-store substitute in [`idempotency_store_port::port_substitute`]."
)]
