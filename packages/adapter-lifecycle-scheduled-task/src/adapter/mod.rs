//! `Send`-future `ILifecyclePort` adapter over private Windows Task Scheduler management, [`filesystem_port::call`], and [`idempotency_store_port::call`] with single-instance lock custody, lease-fenced reconciliation, and direct secret-free `tracing` spans and outcome events (zero measured durations).
//!
//! Cross-references internal folders [`crate::settings`], [`crate::declaration`], and [`crate::error`], shared products [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`], and port modules [`filesystem_port::declaration`], [`filesystem_port::error`], [`filesystem_port::port`], [`filesystem_port::acceptance`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`lifecycle_port::declaration`], [`lifecycle_port::error`], [`lifecycle_port::port`], [`lifecycle_port::acceptance`], [`lifecycle_port::call`], and [`lifecycle_port::reconcile`].
//!
//! Plan-only folder module root for `adapter-lifecycle-scheduled-task/adapter` (zero `Default`, `Arc`, `Rc`, or `unsafe` obligations; zero `bench.rs`).
//! Verified in `#[cfg(test)]` / `test-support` against `lifecycle_port::port_substitute`, `filesystem_port::port_substitute`, `idempotency_store_port::port_substitute`, and `telemetry_capture::capture` with zero production dependency on `telemetry-capture`.
//!
//! Requirements:
//! - `SI-06@v2`
//! - `IC-03@v2`
//! - `XA-03@v2`
//! - `XA-04`
//! - `RO-04`
//! - `RO-05@v2`
