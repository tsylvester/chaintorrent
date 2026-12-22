//! Uniquely owned thread-safe `OsFilesystemError` preserving unconsumed single-use and custody-secret wrappers while confining operating-system I/O and permission failures over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`filesystem_port::declaration`], [`filesystem_port::error`], and [`filesystem_port::port`].
//!
//! Dependencies:
//! - [`crate::declaration`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::error`]
//! - [`filesystem_port::port`]
