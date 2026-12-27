//! Plan-only uniquely owned thread-safe secret-free `IdentityLifecycleError` confining inner port errors unchanged (including `clock-port` and `chain-port/quorum_view`) plus recovery-bundle, offline-kit, progressive-gate, and `S0`–`S9` restore-FSM refusals, projecting into `IdentityStageError` with by-move `IdentityStageUnconsumedInputs` recovery.
//!
//! Cross-references:
//! - Intra-package: [`crate::declaration`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`identity_stage_port::declaration`], [`identity_stage_port::error`], [`identity_stage_port::acceptance`]
//! - Process & custody inner ports: [`entropy_port::declaration`], [`entropy_port::error`], [`clock_port::declaration`], [`clock_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`at_rest_cipher_port::declaration`], [`at_rest_cipher_port::error`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`kdf_port::declaration`], [`kdf_port::error`], [`signature_port::declaration`], [`signature_port::error`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`envelope_port::declaration`], [`envelope_port::error`]
//! - Ledger inner port: [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::quorum_view`]
//! - Custody & identity inner ports: [`custody_port::declaration`], [`custody_port::error`], [`pairing_stage_port::declaration`], [`pairing_stage_port::error`], [`wallet_port::declaration`], [`wallet_port::error`], [`identity_port::declaration`], [`identity_port::error`]
//! - Settlement inner port: [`submission_port::declaration`], [`submission_port::error`]
//!
//! Requirements:
//! - `IW-01`
//! - `IW-02`
//! - `IW-03`
//! - `IW-04`
//! - `IW-05`
//! - `IW-06`
//! - `IW-07`
//! - `EC-04`
//! - `LC-13`
//! - `CR-07`
//! - `XA-04`
//! - `X33`
