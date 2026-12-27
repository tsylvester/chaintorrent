//! Plan-only uniquely owned thread-safe secret-free `InstallCoordinatorError` confining inner errors across all `32` declared inner families and projecting into `InstallStageError` with by-move `UnconsumedInstallStageInputs` recovery.
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers`], [`protocol_products`], [`install_stage_port::declaration`], and [`install_stage_port::error`].
//! Also cross-references [`platform_paths_port`], [`ipc_port`], [`artifact_verifier_port`], [`lifecycle_port`], [`credential_store_port`], [`firewall_port`], [`redirect_port`], [`cas_port`], [`package_host_port`], [`ingest_port`], [`custody_port`], [`pairing_stage_port`], [`wallet_port`], [`identity_port`], [`payment_port`], [`submission_port`], [`publisher_proof_port`], [`claim_verifier_port`], [`chain_port`], [`storage_port`], [`transport_port`], [`discovery_port`], [`seed_host_port`], [`hashing_port`], [`kdf_port`], [`signature_port`], [`chain_forms_port`], [`envelope_port`], [`entropy_port`], [`filesystem_port`], [`idempotency_store_port`], and [`at_rest_cipher_port`].
//!
//! Requirements:
//! - `SI-01`
//! - `SI-02`
//! - `SI-03`
//! - `SI-04`
//! - `SI-05`
//! - `SI-06`
//! - `SI-07`
//! - `SI-08`
//! - `SI-09`
//! - `SI-10`
//! - `SI-11`
//! - `SI-12`
//! - `SI-13`
//! - `SI-14`
//! - `SI-15`
//! - `SI-16`
//! - `SI-17`
//! - `SI-18`
//! - `SI-19`
//! - `SI-20`
//! - `IC-01`
//! - `IC-02`
//! - `IC-03`
//! - `IC-04`
//! - `IC-05`
//! - `IC-06`
//! - `IC-07`
//! - `IC-08`
//! - `XA-04`
