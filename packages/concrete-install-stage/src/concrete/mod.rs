//! Plan-only `Send`-future `IInstallStagePort::invoke` (`Fresh` and `ResumeByKey`) concrete for `InstallStageIdentifier::Coordinator` across all `7` `InstallOperationKind`s converging `VsCodeExtension` and `postinstall`-free `NpmBootstrap`, enforcing pre-decode acceptance, lease-fenced 9-checkpoint `idempotency-store-port`/`at-rest-cipher-port` custody, `SI-20` `CacheOnly` isolation vs. `FullNetworked` onboarding, and passing `install-stage-port/call` producer/consumer contract runners.
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::host_provisioning`], [`boundary_wrappers`], [`protocol_products`], [`install_stage_port::declaration`], [`install_stage_port::error`], [`install_stage_port::port`], [`install_stage_port::acceptance`], [`install_stage_port::call`], and [`install_stage_port::reconcile`].
//! Also cross-references [`entropy_port`], [`filesystem_port`], [`idempotency_store_port`], [`at_rest_cipher_port`], [`hashing_port`], [`kdf_port`], [`signature_port`], [`chain_forms_port`], [`envelope_port`], [`chain_port`], [`storage_port`], [`transport_port`], [`discovery_port`], [`seed_host_port`], [`platform_paths_port`], [`ipc_port`], [`artifact_verifier_port`], [`lifecycle_port`], [`credential_store_port`], [`firewall_port`], [`redirect_port`], [`cas_port`], [`package_host_port`], [`ingest_port`], [`custody_port`], [`pairing_stage_port`], [`wallet_port`], [`identity_port`], [`payment_port`], [`submission_port`], [`publisher_proof_port`], and [`claim_verifier_port`].
//!
//! Requirements:
//! - `SI-01@v3`
//! - `SI-02@v3`
//! - `SI-03@v3`
//! - `SI-04@v3`
//! - `SI-05@v3`
//! - `SI-06@v3`
//! - `SI-07@v3`
//! - `SI-08@v3`
//! - `SI-09@v3`
//! - `SI-10@v3`
//! - `SI-11@v3`
//! - `SI-12@v3`
//! - `SI-13@v3`
//! - `SI-14@v3`
//! - `SI-15@v4`
//! - `SI-16@v3`
//! - `SI-17@v3`
//! - `SI-18@v3`
//! - `SI-19@v3`
//! - `SI-20@v3`
//! - `IC-01@v3`
//! - `IC-02@v3`
//! - `IC-03@v3`
//! - `IC-04@v3`
//! - `IC-05@v3`
//! - `IC-06@v3`
//! - `IC-07@v4`
//! - `IC-08@v3`
//! - `XA-03@v4`
//! - `XA-04`
