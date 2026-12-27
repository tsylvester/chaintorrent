//! Plan-only uniquely owned thread-safe secret-free `HedgedResolutionError` confining inner errors across all `12` declared inner families (including `consumption-stage-port` and `chain-port/quorum_view`) plus `hashing-port` and `chain-forms-port`, and projecting into `ResolutionStageError` with by-move `ResolutionStageUnconsumedSingleUseInputs` recovery and `MAX_GRANT_REQUEST_BATCH_SIZE` fallback.
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers`], [`protocol_products`], [`resolution_stage_port::declaration`], and [`resolution_stage_port::error`].
//! Also cross-references [`cas_port`], [`ingest_port`], [`consumption_stage_port`], [`chain_port`], [`submission_port`], [`transport_port`], [`discovery_port`], [`seed_host_port`], [`custody_port`], [`storage_port`], [`clock_port`], [`idempotency_store_port`], [`hashing_port`], and [`chain_forms_port`].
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
