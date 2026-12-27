//! Plan-only `Send`-future `IRedirectPort` (`invoke` and `observe_settlement`) process-boundary adapter over a private `.npmrc` parser and writer, `filesystem-port/call`, and `idempotency-store-port/call` with compensable backup and restore, preserved scoped and private passthrough registries, zero secret `_authToken` leakage, and direct secret-free `tracing` spans and outcome events (zero measured durations).
//!
//! Depends on [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`],
//! together with [`filesystem_port::declaration`], [`filesystem_port::error`], [`filesystem_port::port`], [`filesystem_port::acceptance`], [`filesystem_port::call`], [`filesystem_port::reconcile`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`redirect_port::declaration`], [`redirect_port::error`], [`redirect_port::port`], [`redirect_port::acceptance`], [`redirect_port::call`], and [`redirect_port::reconcile`] (verified in `#[cfg(test)]` against `redirect_port::port_substitute`, `filesystem_port::port_substitute`, `idempotency_store_port::port_substitute`, and `telemetry_capture::capture`).
//!
//! Requirements:
//! - `SI-07@v3`
//! - `IC-06@v4`
//! - `XA-03@v4`
//! - `XA-04`
//! - `RO-04`
//! - `RO-05@v2`
