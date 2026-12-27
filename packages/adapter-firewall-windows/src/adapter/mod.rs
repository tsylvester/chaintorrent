//! Plan-only Windows Defender Firewall `IFirewallPort` process-boundary adapter over private Windows Defender Firewall rule management and `idempotency-store-port/call` with consented reversible apply, query, compensate, and finalize operations, lease-fenced reconciliation, and direct secret-free `tracing` spans and outcome events (zero measured durations).
//!
//! Depends on [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::swarm_locators`],
//! together with [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`firewall_port::declaration`], [`firewall_port::error`], [`firewall_port::port`], [`firewall_port::acceptance`], [`firewall_port::call`], and [`firewall_port::reconcile`] (verified in `#[cfg(test)]` against `firewall_port::port_substitute`, `idempotency_store_port::port_substitute`, and `telemetry_capture::capture`).
//!
//! Requirements:
//! - `SI-19`
//! - `ST-06`
//! - `XA-03@v2`
//! - `XA-04@v2`
//! - `RO-04`
//! - `RO-05@v2`
