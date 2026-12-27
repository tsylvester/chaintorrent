//! Plan-only folder for macOS platform-paths port adapter.
//!
//! Dependencies:
//! - [`crate::settings`]
//! - [`crate::declaration`]
//! - [`crate::error`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`platform_paths_port::declaration`]
//! - [`platform_paths_port::error`]
//! - [`platform_paths_port::port`]
//! - [`platform_paths_port::acceptance`]
//! - [`platform_paths_port::call`]
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "- [`platform_paths_port::port_substitute`]"
)]
#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]
