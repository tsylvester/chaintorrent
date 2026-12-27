//! `Send`-future `IIngestPort` adapter over a private `0-RTT`-rejecting `rustls` HTTP client, `hashing-port/call` (`CT-MERKLE-512-4K-V1`), and `signature-port/call` (`ECDSA P-256`/`P-384` `LC08`) with direct secret-free `tracing` spans and events (zero measured durations).
//!
//! Dependencies:
//! - [`crate::settings`]
//! - [`crate::declaration`]
//! - [`crate::error`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::merkle_commitment`]
//! - [`protocol_products::key_commitment`]
//! - [`hashing_port::declaration`]
//! - [`hashing_port::error`]
//! - [`hashing_port::port`]
//! - [`hashing_port::call`]
//! - [`signature_port::declaration`]
//! - [`signature_port::error`]
//! - [`signature_port::port`]
//! - [`signature_port::call`]
//! - [`package_host_port::declaration`]
//! - [`ingest_port::declaration`]
//! - [`ingest_port::error`]
//! - [`ingest_port::port`]
//! - [`ingest_port::acceptance`]
//! - [`ingest_port::call`]
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "- [`ingest_port::port_substitute`]"
)]
#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]
