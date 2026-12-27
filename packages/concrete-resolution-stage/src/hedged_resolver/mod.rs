//! Plan-only `pub(crate)` hedged resolution helper owning `ResolvePackage` (`SI-20` `CacheOnly` `[LocalPlaintextCas, IngestSource]` zero-remote-traffic bypass vs. `DefaultHedged` strict 5-stage hedged `PR-03` source order via `clock-port` timers, `PR-06` plaintext CAS isolation, `PR-07` authenticated `consumption-stage-port` decryption gate, `PR-08` non-blocking upstream serve, dead-root marking, and bounded grant-wait fallback when ingest is unavailable) and `SynthesizeOutagePackument` (`PR-09` zero-metadata-store synthesis failing closed on competing alias roots).
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::declaration`], [`crate::error`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`resolution_stage_port::declaration`], [`resolution_stage_port::error`]
//! - Process and cryptographic inner ports: [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`]
//! - Ledger and storage inner ports: [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::acceptance`], [`chain_port::call`], [`chain_port::quorum_view`], [`storage_port::declaration`], [`storage_port::error`], [`storage_port::port`], [`storage_port::acceptance`], [`storage_port::call`]
//! - Swarm inner ports: [`transport_port::declaration`], [`transport_port::error`], [`transport_port::port`], [`transport_port::acceptance`], [`transport_port::call`], [`discovery_port::declaration`], [`discovery_port::error`], [`discovery_port::port`], [`discovery_port::acceptance`], [`discovery_port::admit_peers`], [`discovery_port::aggregate`], [`discovery_port::call`]
//! - CAS, ingest, and custody inner ports: [`cas_port::declaration`], [`cas_port::error`], [`cas_port::port`], [`cas_port::acceptance`], [`cas_port::call`], [`ingest_port::declaration`], [`ingest_port::error`], [`ingest_port::port`], [`ingest_port::acceptance`], [`ingest_port::call`], [`custody_port::declaration`], [`custody_port::error`], [`custody_port::port`], [`custody_port::acceptance`], [`custody_port::call`]
//! - Consumption-stage inner port: [`consumption_stage_port::declaration`], [`consumption_stage_port::error`], [`consumption_stage_port::port`], [`consumption_stage_port::acceptance`], [`consumption_stage_port::call`]
//!
//! Requirements:
//! - `PR-03`
//! - `PR-06`
//! - `PR-07`
//! - `PR-08`
//! - `PR-09`
//! - `SI-20`
