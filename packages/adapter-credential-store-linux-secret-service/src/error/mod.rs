//! Plan-only uniquely owned thread-safe `LinuxSecretServiceError` confining Linux Secret Service D-Bus and keyring handles and errors locally, preserving inner `IdempotencyStoreError` unchanged, and recovering unconsumed single-use wrapping keys by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`credential_store_port::declaration`], and [`credential_store_port::error`].
//!
//! Requirements:
//! - `IW-04`
//! - `CR-07`
//! - `XA-04@v2`
