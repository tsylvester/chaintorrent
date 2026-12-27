//! Plan-only `Send`-future `IResolutionStagePort::invoke` (`Fresh` and `ResumeByKey`) concrete for `ResolutionStageIdentifier::HedgedResolution` across all `5` `ResolutionStageOperationKind`s over `hedged_resolver` and `grant_and_prefetch`, enforcing pre-decode acceptance, `SI-20` cache-only isolation, `FencingToken` lease verification and data-only `ObservedSettlementOutcome` settlement via `idempotency-store-port`, lock-free `.await`, and passing `resolution-stage-port/call` producer/consumer contract runners.
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::hedged_resolver`], [`crate::grant_and_prefetch`], [`boundary_wrappers`], [`protocol_products`], [`resolution_stage_port::declaration`], [`resolution_stage_port::error`], [`resolution_stage_port::port`], [`resolution_stage_port::acceptance`], [`resolution_stage_port::call`], and [`resolution_stage_port::reconcile`].
//! Also cross-references [`clock_port`], [`idempotency_store_port`], [`hashing_port`], [`chain_forms_port`], [`chain_port`], [`storage_port`], [`transport_port`], [`discovery_port`], [`seed_host_port`], [`cas_port`], [`ingest_port`], [`custody_port`], [`submission_port`], and [`consumption_stage_port`].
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
