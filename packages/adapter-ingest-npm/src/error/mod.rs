//! Uniquely owned thread-safe `NpmIngestError` confining HTTP and TLS handles locally while preserving inner `HashingError` and `SignatureError`.
//!
//! Dependencies:
//! - [`crate::declaration`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`hashing_port::declaration`]
//! - [`hashing_port::error`]
//! - [`signature_port::declaration`]
//! - [`signature_port::error`]
//! - [`package_host_port::declaration`]
//! - [`ingest_port::declaration`]
//! - [`ingest_port::error`]
//! - [`ingest_port::port`]
