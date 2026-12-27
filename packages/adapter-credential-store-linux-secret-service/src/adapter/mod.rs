//! Plan-only Linux Secret Service `ICredentialStorePort` process-boundary adapter over private Linux Secret Service storage and `idempotency-store-port/call` with lease-fenced custody, distinct rotation and retirement slots, zeroized `SecretWrapper` output, non-secret `inspect_slot`, and direct secret-free `tracing` spans and outcome events (zero measured durations).
//!
//! Depends on [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::deployment_identity`],
//! together with [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`credential_store_port::declaration`], [`credential_store_port::error`], [`credential_store_port::port`], [`credential_store_port::acceptance`], [`credential_store_port::call`], and [`credential_store_port::reconcile`] (verified in `#[cfg(test)]` against `credential_store_port::port_substitute`, `idempotency_store_port::port_substitute`, and `telemetry_capture::capture`).
//!
//! Requirements:
//! - `IW-04`
//! - `CR-07`
//! - `XA-03@v2`
//! - `XA-04@v2`
//! - `RO-04`
//! - `RO-05@v2`
