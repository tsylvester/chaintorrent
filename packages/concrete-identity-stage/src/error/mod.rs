//! Plan-only uniquely owned thread-safe secret-free `IdentityLifecycleError` confining inner port errors unchanged (including `clock-port` and `chain-port/quorum_view`) plus recovery-bundle, offline-kit, progressive-gate, and `S0`–`S9` restore-FSM refusals, projecting into `IdentityStageError` with by-move `IdentityStageUnconsumedInputs` recovery.
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers`], [`protocol_products`], [`identity_stage_port::declaration`], [`identity_stage_port::error`], [`entropy_port`], [`clock_port`], [`idempotency_store_port`], [`at_rest_cipher_port`], [`hashing_port`], [`kdf_port`], [`signature_port`], [`chain_forms_port`], [`envelope_port`], [`chain_port`], [`chain_port::quorum_view`], [`custody_port`], [`pairing_stage_port`], [`wallet_port`], [`identity_port`], and [`submission_port`].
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
