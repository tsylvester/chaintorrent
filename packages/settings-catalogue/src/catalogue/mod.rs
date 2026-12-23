//! Transactional settings registry operations over `storage-port` (`Settings` and `ConsentTrace` tables) and caller-supplied `clock-port` timestamps providing identical schema introspection across CLI, desktop, VS Code, and IPC surfaces, reinstall user-override preservation, backup-before-apply, repointable six-store-root migration plan preparation, direct secret-free instrumentation verified in tests via `telemetry-capture`, and durable typed `consent_trace` persistence (including `PCN-CACHE-ONLY-MODE`, first-run ~2x disclosure, and reserved unavailable `account-link`).
//!
//! Dependencies:
//! - [`crate::declaration`]
//! - [`crate::error`]
//! - [`crate::admission`]
//! - [`crate::document_codec`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::key_commitment`]
//! - [`protocol_products::intent_and_voucher_forms`]
//! - [`protocol_products::compatibility_suite`]
//! - [`artifact_verifier_port::declaration`]
//! - [`clock_port::declaration`]
//! - [`clock_port::error`]
//! - [`clock_port::port`]
//! - [`clock_port::acceptance`]
//! - [`clock_port::call`]
//! - [`credential_store_port::declaration`]
//! - [`firewall_port::declaration`]
//! - [`ipc_port::declaration`]
//! - [`lifecycle_port::declaration`]
//! - [`platform_paths_port::declaration`]
//! - [`redirect_port::declaration`]
//! - [`storage_port::declaration`]
//! - [`storage_port::error`]
//! - [`storage_port::port`]
//! - [`storage_port::acceptance`]
//! - [`storage_port::call`]
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "- [`clock_port::port_substitute`]",
    doc = "- [`storage_port::port_substitute`]"
)]
