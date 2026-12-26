//! `Send`-future `IStoragePort` adapter implementation over private `redb` tables and `filesystem-port/call` across all six `ST-02` store roots with separate `PlaintextCas` vs. `CiphertextStore` budgets, `Obligated` vs. `Voluntary` holding retention, additive schema versioning with zero persisted errors, and secret-free direct `tracing` spans and events with zero measured durations.
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`canonical_codec::field_frame`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`filesystem_port::port`], [`filesystem_port::call`], [`storage_port::declaration`], [`storage_port::error`], [`storage_port::port`], [`storage_port::acceptance`], and [`storage_port::call`].
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references [`filesystem_port::port_substitute`] and [`storage_port::port_substitute`] behind `test-support` for deterministic port-contract verification."
)]
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
