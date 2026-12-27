//! Uniquely owned thread-safe `FilesystemCasError` preserving inner `FilesystemError`, `IdempotencyStoreError`, `HashingError`, and `StorageError` with single-use ticket recovery over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`hashing_port::declaration`], [`hashing_port::error`], [`storage_port::declaration`], [`storage_port::error`], [`cas_port::declaration`], [`cas_port::error`], and [`cas_port::port`].
//!
//! Dependencies:
//! - [`crate::declaration`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::error`]
//! - [`idempotency_store_port::declaration`]
//! - [`idempotency_store_port::error`]
//! - [`hashing_port::declaration`]
//! - [`hashing_port::error`]
//! - [`storage_port::declaration`]
//! - [`storage_port::error`]
//! - [`cas_port::declaration`]
//! - [`cas_port::error`]
//! - [`cas_port::port`]
