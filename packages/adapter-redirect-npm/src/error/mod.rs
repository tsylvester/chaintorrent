//! Plan-only uniquely owned thread-safe `NpmRedirectError` confining `.npmrc` parser and writer failures locally, preserving inner `FilesystemError` and `IdempotencyStoreError` unchanged, and recovering unconsumed single-use presence nonces by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`redirect_port::declaration`], and [`redirect_port::error`].
//!
//! Requirements:
//! - `SI-07`
//! - `IC-06`
//! - `XA-04`
