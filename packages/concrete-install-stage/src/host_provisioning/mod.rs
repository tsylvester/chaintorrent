//! Plan-only `pub(crate)` host provisioning helper owning platform/artifact verification, atomic six-store-root creation/permissioning and migration, OS service lifecycle and consented firewall rules, reversible npm redirect with pre-change backup, and active 5-state end-to-end health probing.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::declaration`], [`crate::error`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`install_stage_port::declaration`], [`install_stage_port::error`], [`install_stage_port::port`], [`install_stage_port::acceptance`]
//! - Process & storage inner ports: [`filesystem_port::declaration`], [`filesystem_port::error`], [`filesystem_port::port`], [`filesystem_port::acceptance`], [`filesystem_port::call`], [`filesystem_port::reconcile`], [`storage_port::declaration`], [`storage_port::error`], [`storage_port::port`], [`storage_port::acceptance`], [`storage_port::call`]
//! - Platform boundary inner ports: [`platform_paths_port::declaration`], [`platform_paths_port::error`], [`platform_paths_port::port`], [`platform_paths_port::acceptance`], [`platform_paths_port::call`], [`ipc_port::declaration`], [`ipc_port::error`], [`ipc_port::port`], [`ipc_port::acceptance`], [`ipc_port::call`], [`artifact_verifier_port::declaration`], [`artifact_verifier_port::error`], [`artifact_verifier_port::port`], [`artifact_verifier_port::acceptance`], [`artifact_verifier_port::call`]
//! - Host service & redirect inner ports: [`lifecycle_port::declaration`], [`lifecycle_port::error`], [`lifecycle_port::port`], [`lifecycle_port::acceptance`], [`lifecycle_port::call`], [`lifecycle_port::reconcile`], [`credential_store_port::declaration`], [`credential_store_port::error`], [`credential_store_port::port`], [`credential_store_port::acceptance`], [`credential_store_port::call`], [`credential_store_port::reconcile`], [`firewall_port::declaration`], [`firewall_port::error`], [`firewall_port::port`], [`firewall_port::acceptance`], [`firewall_port::call`], [`firewall_port::reconcile`], [`redirect_port::declaration`], [`redirect_port::error`], [`redirect_port::port`], [`redirect_port::acceptance`], [`redirect_port::call`], [`redirect_port::reconcile`]
//! - CAS, package-host & ingest inner ports: [`cas_port::declaration`], [`cas_port::error`], [`cas_port::port`], [`cas_port::acceptance`], [`cas_port::call`], [`cas_port::reconcile`], [`package_host_port::declaration`], [`package_host_port::error`], [`package_host_port::port`], [`package_host_port::acceptance`], [`package_host_port::call`], [`ingest_port::declaration`], [`ingest_port::error`], [`ingest_port::port`], [`ingest_port::acceptance`], [`ingest_port::call`]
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
