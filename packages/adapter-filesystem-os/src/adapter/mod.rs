//! `Send`-future `IFilesystemPort` operating-system adapter over principal-permissioned directories and same-volume `{holder_root}/tmp/` `.tmp`/`.bak` atomic temp-then-rename (`Fresh`/`ResumeByKey`) with contract runners over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`filesystem_port::port`], [`filesystem_port::acceptance`], and [`filesystem_port::call`].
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
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::error`]
//! - [`filesystem_port::port`]
//! - [`filesystem_port::acceptance`]
//! - [`filesystem_port::call`]
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "- [`filesystem_port::port_substitute`]"
)]
