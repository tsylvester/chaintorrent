//! Plan-only uniquely owned thread-safe secret-free `HedgedResolutionError` confining inner errors across all `12` declared inner families (including `consumption-stage-port` and `chain-port/quorum_view`) plus `hashing-port` and `chain-forms-port`, and projecting into `ResolutionStageError` with by-move `ResolutionStageUnconsumedSingleUseInputs` recovery and `MAX_GRANT_REQUEST_BATCH_SIZE` fallback.
//!
//! Cross-references:
//! - Intra-package: [`crate::declaration`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`resolution_stage_port::declaration`], [`resolution_stage_port::error`], [`resolution_stage_port::acceptance`]
//! - Process, custody, and cryptographic inner ports: [`clock_port::declaration`], [`clock_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`hashing_port::declaration`], [`hashing_port::error`], [`chain_forms_port::declaration`], [`chain_forms_port::error`]
//! - Ledger, storage, and swarm inner ports: [`chain_port::declaration`], [`chain_port::error`], [`chain_port::quorum_view`], [`storage_port::declaration`], [`storage_port::error`], [`transport_port::declaration`], [`transport_port::error`], [`discovery_port::declaration`], [`discovery_port::error`], [`seed_host_port::declaration`], [`seed_host_port::error`]
//! - CAS, ingest, custody, submission, and consumption-stage inner ports: [`cas_port::declaration`], [`cas_port::error`], [`ingest_port::declaration`], [`ingest_port::error`], [`custody_port::declaration`], [`custody_port::error`], [`submission_port::declaration`], [`submission_port::error`], [`consumption_stage_port::declaration`], [`consumption_stage_port::error`]
//!
//! Requirements:
//! - `PR-03`
//! - `PR-06`
//! - `PR-07`
//! - `PR-08`
//! - `PR-09`
//! - `PR-10`
//! - `PR-11`
//! - `PR-12`
//! - `LC-12`
//! - `SI-13`
//! - `SI-20`
//! - `XA-04`
