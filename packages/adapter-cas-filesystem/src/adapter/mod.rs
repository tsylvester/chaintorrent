//! `Send`-future `ICasPort` adapter implementing atomic temp-then-rename `CT-MERKLE-512-4K-V1` commit, zero symlinks, and zero-network hit serving over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`filesystem_port::call`], [`idempotency_store_port::call`], [`hashing_port::call`], [`storage_port::call`], and [`cas_port::port`].
//!
//! Dependencies:
//! - [`crate::settings`]
//! - [`crate::declaration`]
//! - [`crate::error`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::merkle_commitment`]
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::error`]
//! - [`filesystem_port::port`]
//! - [`filesystem_port::acceptance`]
//! - [`filesystem_port::call`]
//! - [`idempotency_store_port::declaration`]
//! - [`idempotency_store_port::error`]
//! - [`idempotency_store_port::port`]
//! - [`idempotency_store_port::acceptance`]
//! - [`idempotency_store_port::call`]
//! - [`hashing_port::declaration`]
//! - [`hashing_port::error`]
//! - [`hashing_port::port`]
//! - [`hashing_port::acceptance`]
//! - [`hashing_port::call`]
//! - [`storage_port::declaration`]
//! - [`storage_port::error`]
//! - [`storage_port::port`]
//! - [`storage_port::acceptance`]
//! - [`storage_port::call`]
//! - [`cas_port::declaration`]
//! - [`cas_port::error`]
//! - [`cas_port::port`]
//! - [`cas_port::acceptance`]
//! - [`cas_port::call`]
//! - [`cas_port::reconcile`]
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "- [`cas_port::port_substitute`]",
    doc = "- [`filesystem_port::port_substitute`]",
    doc = "- [`idempotency_store_port::port_substitute`]",
    doc = "- [`storage_port::port_substitute`]"
)]
#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]
