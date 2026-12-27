//! Plan-only uniquely owned thread-safe secret-free `InstallCoordinatorError` confining inner errors across all `32` declared inner families and projecting into `InstallStageError` with by-move `UnconsumedInstallStageInputs` recovery.
//!
//! Cross-references:
//! - Intra-package: [`crate::declaration`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`install_stage_port::declaration`], [`install_stage_port::error`], [`install_stage_port::acceptance`]
//! - Process & custody inner ports: [`entropy_port::declaration`], [`entropy_port::error`], [`filesystem_port::declaration`], [`filesystem_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`at_rest_cipher_port::declaration`], [`at_rest_cipher_port::error`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`kdf_port::declaration`], [`kdf_port::error`], [`signature_port::declaration`], [`signature_port::error`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`envelope_port::declaration`], [`envelope_port::error`]
//! - Ledger & swarm inner ports: [`chain_port::declaration`], [`chain_port::error`], [`storage_port::declaration`], [`storage_port::error`], [`transport_port::declaration`], [`transport_port::error`], [`discovery_port::declaration`], [`discovery_port::error`], [`seed_host_port::declaration`], [`seed_host_port::error`]
//! - Platform boundary inner ports: [`platform_paths_port::declaration`], [`platform_paths_port::error`], [`ipc_port::declaration`], [`ipc_port::error`], [`artifact_verifier_port::declaration`], [`artifact_verifier_port::error`]
//! - Host service & redirect inner ports: [`lifecycle_port::declaration`], [`lifecycle_port::error`], [`credential_store_port::declaration`], [`credential_store_port::error`], [`firewall_port::declaration`], [`firewall_port::error`], [`redirect_port::declaration`], [`redirect_port::error`]
//! - CAS, package-host & ingest inner ports: [`cas_port::declaration`], [`cas_port::error`], [`package_host_port::declaration`], [`package_host_port::error`], [`ingest_port::declaration`], [`ingest_port::error`]
//! - Custody & identity inner ports: [`custody_port::declaration`], [`custody_port::error`], [`pairing_stage_port::declaration`], [`pairing_stage_port::error`], [`wallet_port::declaration`], [`wallet_port::error`], [`identity_port::declaration`], [`identity_port::error`]
//! - Settlement & claim inner ports: [`payment_port::declaration`], [`payment_port::error`], [`submission_port::declaration`], [`submission_port::error`], [`publisher_proof_port::declaration`], [`publisher_proof_port::error`], [`claim_verifier_port::declaration`], [`claim_verifier_port::error`]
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
