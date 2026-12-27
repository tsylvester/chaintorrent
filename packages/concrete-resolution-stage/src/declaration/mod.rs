//! Plan-only static `ResolutionStageMemberDeclaration` for `ResolutionStageIdentifier::HedgedResolution` matching `ResolutionStageMemberDeclaration::for_member` across both operating modes, `5` operations, `134` input forms, `90` output forms, `10` cross-slot relations, all `12` `ResolutionInnerFamilySlot`s (including `ConsumptionStage`), `Compensable`/`Resumable` finality, and `LeaseFencedReconcileOnLapse`.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`resolution_stage_port::declaration`]
//!
//! Requirements:
//! - `IC-05`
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
