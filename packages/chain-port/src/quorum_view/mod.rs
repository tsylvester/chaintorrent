//! Lock-free-across-`await` 2-of-3 quorum view aggregation across configured Stage-1 `Base` or Stage-2 `Chain_PQ` endpoints at a common settlement reference within `τ_soft` freshness bounds over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::call`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::compatibility_suite`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], and [`clock_port::call`].
//!
//! Owns lock-free-across-`await` 2-of-3 quorum view aggregation over `chain-port` family calls across configured `Base` or `Chain_PQ` RPC endpoints pinned to a common `SettlementReference` and verified within `τ_soft` freshness bounds through [`clock_port::call`], failing closed on endpoint divergence, insufficient quorum, backward clock regression, or `τ_soft` staleness with zero lock guards held across `await` points.
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references the stateful chain and clock substitutes in [`crate::port_substitute`] and [`clock_port::port_substitute`]."
)]
