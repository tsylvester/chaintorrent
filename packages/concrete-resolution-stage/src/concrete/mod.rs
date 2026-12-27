//! Plan-only `Send`-future `IResolutionStagePort::invoke` (`Fresh` and `ResumeByKey`) concrete for `ResolutionStageIdentifier::HedgedResolution` across all `5` `ResolutionStageOperationKind`s over `hedged_resolver` and `grant_and_prefetch`, enforcing pre-decode acceptance, `SI-20` cache-only isolation, `FencingToken` lease verification and data-only `ObservedSettlementOutcome` settlement via `idempotency-store-port`, lock-free `.await`, and passing `resolution-stage-port/call` producer/consumer contract runners.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::hedged_resolver`], [`crate::grant_and_prefetch`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`resolution_stage_port::declaration`], [`resolution_stage_port::error`], [`resolution_stage_port::port`], [`resolution_stage_port::acceptance`], [`resolution_stage_port::call`], [`resolution_stage_port::reconcile`]
//! - Process and custody-store inner ports: [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::acceptance`], [`chain_forms_port::call`]
//! - Ledger and storage inner ports: [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::acceptance`], [`chain_port::call`], [`chain_port::quorum_view`], [`storage_port::declaration`], [`storage_port::error`], [`storage_port::port`], [`storage_port::acceptance`], [`storage_port::call`]
//! - Swarm inner ports: [`transport_port::declaration`], [`transport_port::error`], [`transport_port::port`], [`transport_port::acceptance`], [`transport_port::call`], [`discovery_port::declaration`], [`discovery_port::error`], [`discovery_port::port`], [`discovery_port::acceptance`], [`discovery_port::admit_peers`], [`discovery_port::aggregate`], [`discovery_port::call`], [`seed_host_port::declaration`], [`seed_host_port::error`], [`seed_host_port::port`], [`seed_host_port::acceptance`], [`seed_host_port::call`], [`seed_host_port::reconcile`]
//! - CAS and ingest inner ports: [`cas_port::declaration`], [`cas_port::error`], [`cas_port::port`], [`cas_port::acceptance`], [`cas_port::call`], [`cas_port::reconcile`], [`ingest_port::declaration`], [`ingest_port::error`], [`ingest_port::port`], [`ingest_port::acceptance`], [`ingest_port::call`]
//! - Custody, submission, and consumption-stage inner ports: [`custody_port::declaration`], [`custody_port::error`], [`custody_port::port`], [`custody_port::acceptance`], [`custody_port::call`], [`custody_port::reconcile`], [`submission_port::declaration`], [`submission_port::error`], [`submission_port::port`], [`submission_port::acceptance`], [`submission_port::call`], [`submission_port::reconcile`], [`consumption_stage_port::declaration`], [`consumption_stage_port::error`], [`consumption_stage_port::port`], [`consumption_stage_port::acceptance`], [`consumption_stage_port::call`]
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
//! - `XA-03@v3`
//! - `XA-04`
