//! Reusable `test-support` runtime error, compensation-failure, and single-use recovery builders for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use super::interface::{
    OrchestratorFailureDisposition, OrchestratorFamilyIdentifier, RecoveredInputOrigin, SlotName,
    StageId,
};
use super::interface_runtime::{
    CompensationStageFailure, CompensationStageFailureParams, OrchestratorError,
    OrchestratorErrorConstructorParams, RecoveredSingleUseInput, RecoveredSingleUseInputParams,
    StageFailureContext,
};
use super::mock::{
    SampleOpaqueFamilyErrorOverrides, build_sample_opaque_family_error, build_slot_name,
    build_stage_failure_context, build_stage_id,
};

/// Optional field overrides for [`build_compensation_stage_failure_params`] and [`build_compensation_stage_failure`].
#[derive(Debug, Default)]
pub struct CompensationStageFailureParamsOverrides {
    /// Optional replacement [`StageId`].
    pub stage_id: Option<StageId>,
    /// Optional replacement [`OrchestratorFamilyIdentifier`].
    pub family: Option<OrchestratorFamilyIdentifier>,
    /// Optional replacement for the optional compensation [`StageIdempotencyKey`].
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement opaque compensation failure source.
    pub source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// Builds a valid [`CompensationStageFailureParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_compensation_stage_failure_params(
    overrides: CompensationStageFailureParamsOverrides,
) -> CompensationStageFailureParams {
    let family = overrides
        .family
        .unwrap_or(OrchestratorFamilyIdentifier::Payment);
    CompensationStageFailureParams {
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| build_stage_id(Default::default())),
        family,
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                    ..Default::default()
                },
            ))
        }),
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_sample_opaque_family_error(
                SampleOpaqueFamilyErrorOverrides {
                    family: Some(family),
                    code: None,
                },
            ))
        }),
    }
}

/// Builds a valid real [`CompensationStageFailure`] instance from [`build_compensation_stage_failure_params`].
#[must_use]
pub fn build_compensation_stage_failure(
    overrides: CompensationStageFailureParamsOverrides,
) -> CompensationStageFailure {
    CompensationStageFailure::try_new(build_compensation_stage_failure_params(overrides)).expect(
        "built CompensationStageFailureParams satisfy compensation idempotency scope invariants",
    )
}

/// Optional field overrides for [`build_recovered_single_use_input_params`] and [`build_recovered_single_use_input`].
#[derive(Debug, Default)]
pub struct RecoveredSingleUseInputParamsOverrides {
    /// Optional replacement [`StageId`].
    pub stage_id: Option<StageId>,
    /// Optional replacement [`SlotName`].
    pub slot_name: Option<SlotName>,
    /// Optional replacement [`RecoveredInputOrigin`].
    pub origin: Option<RecoveredInputOrigin>,
    /// Optional replacement move-only [`SingleUseWrapper`].
    pub wrapper: Option<SingleUseWrapper>,
}

/// Builds a valid [`RecoveredSingleUseInputParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_recovered_single_use_input_params(
    overrides: RecoveredSingleUseInputParamsOverrides,
) -> RecoveredSingleUseInputParams {
    RecoveredSingleUseInputParams {
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| build_stage_id(Default::default())),
        slot_name: overrides
            .slot_name
            .unwrap_or_else(|| build_slot_name(Default::default())),
        origin: overrides
            .origin
            .unwrap_or(RecoveredInputOrigin::TriggeringStage),
        wrapper: overrides.wrapper.unwrap_or_else(|| {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a valid real move-only [`RecoveredSingleUseInput`] instance from [`build_recovered_single_use_input_params`].
#[must_use]
pub fn build_recovered_single_use_input(
    overrides: RecoveredSingleUseInputParamsOverrides,
) -> RecoveredSingleUseInput {
    RecoveredSingleUseInput::new(build_recovered_single_use_input_params(overrides))
}

/// Optional field overrides for [`build_orchestrator_error_constructor_params`] and [`build_orchestrator_error`].
#[derive(Debug, Default)]
pub struct OrchestratorErrorConstructorParamsOverrides {
    /// Optional replacement [`StageFailureContext`].
    pub trigger_stage: Option<StageFailureContext>,
    /// Optional replacement for the optional run-level [`StageIdempotencyKey`].
    pub run_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`OrchestratorFailureDisposition`].
    pub disposition: Option<OrchestratorFailureDisposition>,
    /// Optional replacement for the optional [`ObservedSettlementOutcome`].
    pub observed_settlement: Option<Option<ObservedSettlementOutcome>>,
    /// Optional replacement opaque triggering error source.
    pub trigger_source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    /// Optional replacement reverse-topological compensation failures.
    pub compensation_failures: Option<Vec<CompensationStageFailure>>,
    /// Optional replacement move-only recovered single-use inputs.
    pub recovered_single_use_inputs: Option<Vec<RecoveredSingleUseInput>>,
}

/// Builds a valid [`OrchestratorErrorConstructorParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_orchestrator_error_constructor_params(
    overrides: OrchestratorErrorConstructorParamsOverrides,
) -> OrchestratorErrorConstructorParams {
    let trigger_stage = overrides
        .trigger_stage
        .unwrap_or_else(|| build_stage_failure_context(Default::default()));
    let disposition = overrides
        .disposition
        .unwrap_or(OrchestratorFailureDisposition::PreEffectFailure);
    let observed_settlement = overrides
        .observed_settlement
        .unwrap_or_else(|| match disposition {
            OrchestratorFailureDisposition::ReplayedFailure => {
                Some(build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                ))
            }
            OrchestratorFailureDisposition::ValueRefusal
            | OrchestratorFailureDisposition::PreEffectFailure
            | OrchestratorFailureDisposition::SettledPostEffectFailure
            | OrchestratorFailureDisposition::AmbiguousInFlightFailure => None,
        });
    let trigger_family = trigger_stage.family;
    OrchestratorErrorConstructorParams {
        trigger_stage,
        run_idempotency_key: overrides.run_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(IdempotencyScopeKind::SagaRun),
                    ..Default::default()
                },
            ))
        }),
        disposition,
        observed_settlement,
        trigger_source: overrides.trigger_source.unwrap_or_else(|| {
            Box::new(build_sample_opaque_family_error(
                SampleOpaqueFamilyErrorOverrides {
                    family: Some(trigger_family),
                    code: None,
                },
            ))
        }),
        compensation_failures: overrides.compensation_failures.unwrap_or_default(),
        recovered_single_use_inputs: overrides.recovered_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds a valid real [`OrchestratorError`] instance from [`build_orchestrator_error_constructor_params`].
#[must_use]
pub fn build_orchestrator_error(
    overrides: OrchestratorErrorConstructorParamsOverrides,
) -> OrchestratorError {
    OrchestratorError::try_new(build_orchestrator_error_constructor_params(overrides)).expect(
        "built OrchestratorErrorConstructorParams satisfy scope, bound, disposition, and recovery invariants",
    )
}
