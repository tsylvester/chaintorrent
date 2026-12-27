//! Plan-only `pub(crate)` host provisioning helper owning platform/artifact verification, atomic six-store-root creation/permissioning and migration, OS service lifecycle and consented firewall rules, reversible npm redirect with pre-change backup, and active 5-state end-to-end health probing.
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers`], [`protocol_products`], [`install_stage_port`], [`filesystem_port`], [`storage_port`], [`platform_paths_port`], [`ipc_port`], [`artifact_verifier_port`], [`lifecycle_port`], [`credential_store_port`], [`firewall_port`], [`redirect_port`], [`cas_port`], [`package_host_port`], and [`ingest_port`].
//!
//! Requirements:
//! - `SI-03`
//! - `SI-04`
//! - `SI-05`
//! - `SI-06`
//! - `SI-07`
//! - `SI-08`
//! - `SI-13`
//! - `SI-14`
//! - `SI-16`
//! - `SI-17`
//! - `SI-18`
//! - `IC-02`
//! - `IC-03`
//! - `IC-06`
//! - `IC-07`
//! - `IC-08`
