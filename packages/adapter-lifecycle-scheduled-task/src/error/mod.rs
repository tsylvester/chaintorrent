//! Uniquely owned thread-safe `ScheduledTaskLifecycleError` confining Windows Task Scheduler supervisor errors locally, preserving inner `FilesystemError` and `IdempotencyStoreError` unchanged, and recovering unconsumed single-use lifecycle authorizations by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`lifecycle_port::declaration`], and [`lifecycle_port::error`].
//!
//! Plan-only folder module root for `adapter-lifecycle-scheduled-task/error` (zero `Default`, `Arc`, `Rc`, `tracing`, or `unsafe` obligations; zero `bench.rs`).
//!
//! Requirements:
//! - `SI-06@v2`
//! - `IC-03@v2`
//! - `XA-04`
