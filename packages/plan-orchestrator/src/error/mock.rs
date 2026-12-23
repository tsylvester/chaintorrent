//! Reusable `test-support` opaque fixture error and owned-object builders for [`super`].

#![allow(clippy::expect_used)]

use std::fmt::{Display, Formatter};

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
    OrchestratorFailureDisposition, OrchestratorFamilyIdentifier, RecoveredInputOrigin,
    ServiceDeclarationRefusalKind, SlotName, SlotNameConstructorParams, StageId,
    StageIdConstructorParams,
};
use super::interface_refusals::{
    CompositionRefusal, CompositionRefusalDetail, ConfigurationRefusal, ConfigurationRefusalDetail,
    FamilyAcceptanceRefusalParams, FoldCompositionRefusalParams, IntakeConfigurationRefusalParams,
    MemberSettingsRefusalParams, ServiceDeclarationRefusal, ServiceDeclarationRefusalParams,
};
use super::interface_runtime::{
    CompensationStageFailure, CompensationStageFailureParams, OrchestratorError,
    OrchestratorErrorConstructorParams, RecoveredSingleUseInput, RecoveredSingleUseInputParams,
    StageFailureContext,
};

const DEFAULT_STAGE_ID_RAW: &str = "stage_alpha";
const DEFAULT_SLOT_NAME_RAW: &str = "primary_input";
const DEFAULT_SAMPLE_ERROR_CODE: u16 = 1;

/// Deterministic secret-free opaque fixture error proving typed reference downcasting without per-family wrappers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SampleOpaqueFamilyError {
    /// Upstream family port identifier attributed to the sample error.
    pub family: OrchestratorFamilyIdentifier,
    /// Deterministic non-secret diagnostic code distinguishing sample instances.
    pub code: u16,
}

impl Display for SampleOpaqueFamilyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample opaque family error (family={}, code={})",
            self.family.name(),
            self.code
        )
    }
}

impl std::error::Error for SampleOpaqueFamilyError {}

/// Optional field overrides for [`build_sample_opaque_family_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SampleOpaqueFamilyErrorOverrides {
    /// Optional replacement [`OrchestratorFamilyIdentifier`].
    pub family: Option<OrchestratorFamilyIdentifier>,
    /// Optional replacement deterministic diagnostic code.
    pub code: Option<u16>,
}

/// Builds a valid deterministic [`SampleOpaqueFamilyError`] with documented defaults and overrides.
#[must_use]
pub fn build_sample_opaque_family_error(
    overrides: SampleOpaqueFamilyErrorOverrides,
) -> SampleOpaqueFamilyError {
    SampleOpaqueFamilyError {
        family: overrides
            .family
            .unwrap_or(OrchestratorFamilyIdentifier::Chain),
        code: overrides.code.unwrap_or(DEFAULT_SAMPLE_ERROR_CODE),
    }
}

/// Optional field overrides for [`build_stage_id_constructor_params`] and [`build_stage_id`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StageIdConstructorParamsOverrides {
    /// Optional replacement raw stage identifier string.
    pub raw: Option<String>,
}

/// Builds a valid [`StageIdConstructorParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_stage_id_constructor_params(
    overrides: StageIdConstructorParamsOverrides,
) -> StageIdConstructorParams {
    StageIdConstructorParams {
        raw: overrides
            .raw
            .unwrap_or_else(|| DEFAULT_STAGE_ID_RAW.to_owned()),
    }
}

/// Builds a valid real [`StageId`] instance from [`build_stage_id_constructor_params`].
#[must_use]
pub fn build_stage_id(overrides: StageIdConstructorParamsOverrides) -> StageId {
    StageId::try_new(build_stage_id_constructor_params(overrides))
        .expect("built StageIdConstructorParams satisfy bounded identifier invariants")
}

/// Optional field overrides for [`build_slot_name_constructor_params`] and [`build_slot_name`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SlotNameConstructorParamsOverrides {
    /// Optional replacement raw slot name string.
    pub raw: Option<String>,
}

/// Builds a valid [`SlotNameConstructorParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_slot_name_constructor_params(
    overrides: SlotNameConstructorParamsOverrides,
) -> SlotNameConstructorParams {
    SlotNameConstructorParams {
        raw: overrides
            .raw
            .unwrap_or_else(|| DEFAULT_SLOT_NAME_RAW.to_owned()),
    }
}

/// Builds a valid real [`SlotName`] instance from [`build_slot_name_constructor_params`].
#[must_use]
pub fn build_slot_name(overrides: SlotNameConstructorParamsOverrides) -> SlotName {
    SlotName::try_new(build_slot_name_constructor_params(overrides))
        .expect("built SlotNameConstructorParams satisfy bounded slot-name invariants")
}

/// Optional field overrides for [`build_stage_failure_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StageFailureContextOverrides {
    /// Optional replacement [`StageId`].
    pub stage_id: Option<StageId>,
    /// Optional replacement [`OrchestratorFamilyIdentifier`].
    pub family: Option<OrchestratorFamilyIdentifier>,
    /// Optional replacement for the optional stage-scoped [`StageIdempotencyKey`].
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
}

/// Builds a valid [`StageFailureContext`] instance with documented defaults and overrides.
#[must_use]
pub fn build_stage_failure_context(overrides: StageFailureContextOverrides) -> StageFailureContext {
    StageFailureContext {
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| build_stage_id(Default::default())),
        family: overrides
            .family
            .unwrap_or(OrchestratorFamilyIdentifier::Chain),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_intake_configuration_refusal_params`] and [`build_configuration_refusal`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntakeConfigurationRefusalParamsOverrides {
    /// Optional replacement [`ConfigurationRefusalDetail`].
    pub detail: Option<ConfigurationRefusalDetail>,
}

/// Builds a valid [`IntakeConfigurationRefusalParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_intake_configuration_refusal_params(
    overrides: IntakeConfigurationRefusalParamsOverrides,
) -> IntakeConfigurationRefusalParams {
    IntakeConfigurationRefusalParams {
        detail: overrides
            .detail
            .unwrap_or(ConfigurationRefusalDetail::MissingSchemaVersion),
    }
}

/// Optional field overrides for [`build_member_settings_refusal_params`].
#[derive(Debug, Default)]
pub struct MemberSettingsRefusalParamsOverrides {
    /// Optional replacement for the optional attributed [`StageId`].
    pub stage_id: Option<Option<StageId>>,
    /// Optional replacement [`OrchestratorFamilyIdentifier`].
    pub family: Option<OrchestratorFamilyIdentifier>,
    /// Optional replacement opaque member settings-admission error source.
    pub source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// Builds a valid [`MemberSettingsRefusalParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_member_settings_refusal_params(
    overrides: MemberSettingsRefusalParamsOverrides,
) -> MemberSettingsRefusalParams {
    let family = overrides
        .family
        .unwrap_or(OrchestratorFamilyIdentifier::Chain);
    MemberSettingsRefusalParams {
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| Some(build_stage_id(Default::default()))),
        family,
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

/// Builds a valid real [`ConfigurationRefusal`] instance from [`build_intake_configuration_refusal_params`].
#[must_use]
pub fn build_configuration_refusal(
    overrides: IntakeConfigurationRefusalParamsOverrides,
) -> ConfigurationRefusal {
    ConfigurationRefusal::try_from_intake(build_intake_configuration_refusal_params(overrides))
        .expect("built IntakeConfigurationRefusalParams satisfy intake refusal invariants")
}

/// Optional field overrides for [`build_service_declaration_refusal_params`] and [`build_service_declaration_refusal`].
#[derive(Debug, Default)]
pub struct ServiceDeclarationRefusalParamsOverrides {
    /// Optional replacement [`OrchestratorFamilyIdentifier`].
    pub family: Option<OrchestratorFamilyIdentifier>,
    /// Optional replacement for the optional attributed [`StageId`].
    pub stage_id: Option<Option<StageId>>,
    /// Optional replacement [`ServiceDeclarationRefusalKind`].
    pub kind: Option<ServiceDeclarationRefusalKind>,
    /// Optional replacement for the optional opaque pre-fold read error source.
    pub source: Option<Option<Box<dyn std::error::Error + Send + Sync + 'static>>>,
}

/// Builds a valid [`ServiceDeclarationRefusalParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_service_declaration_refusal_params(
    overrides: ServiceDeclarationRefusalParamsOverrides,
) -> ServiceDeclarationRefusalParams {
    let family = overrides
        .family
        .unwrap_or(OrchestratorFamilyIdentifier::Chain);
    ServiceDeclarationRefusalParams {
        family,
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| Some(build_stage_id(Default::default()))),
        kind: overrides
            .kind
            .unwrap_or(ServiceDeclarationRefusalKind::CapabilityReadFailed),
        source: overrides.source.unwrap_or_else(|| {
            Some(Box::new(build_sample_opaque_family_error(
                SampleOpaqueFamilyErrorOverrides {
                    family: Some(family),
                    code: None,
                },
            )))
        }),
    }
}

/// Builds a valid real [`ServiceDeclarationRefusal`] instance from [`build_service_declaration_refusal_params`].
#[must_use]
pub fn build_service_declaration_refusal(
    overrides: ServiceDeclarationRefusalParamsOverrides,
) -> ServiceDeclarationRefusal {
    ServiceDeclarationRefusal::new(build_service_declaration_refusal_params(overrides))
}

/// Optional field overrides for [`build_fold_composition_refusal_params`] and [`build_composition_refusal`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FoldCompositionRefusalParamsOverrides {
    /// Optional replacement [`CompositionRefusalDetail`].
    pub detail: Option<CompositionRefusalDetail>,
}

/// Builds a valid [`FoldCompositionRefusalParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_fold_composition_refusal_params(
    overrides: FoldCompositionRefusalParamsOverrides,
) -> FoldCompositionRefusalParams {
    FoldCompositionRefusalParams {
        detail: overrides.detail.unwrap_or_else(|| {
            CompositionRefusalDetail::MissingMemberDeclaration {
                stage_id: build_stage_id(Default::default()),
                family: OrchestratorFamilyIdentifier::Chain,
            }
        }),
    }
}

/// Optional field overrides for [`build_family_acceptance_refusal_params`].
#[derive(Debug, Default)]
pub struct FamilyAcceptanceRefusalParamsOverrides {
    /// Optional replacement [`StageId`].
    pub stage_id: Option<StageId>,
    /// Optional replacement [`OrchestratorFamilyIdentifier`].
    pub family: Option<OrchestratorFamilyIdentifier>,
    /// Optional replacement opaque family acceptance error source.
    pub acceptance_source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// Builds a valid [`FamilyAcceptanceRefusalParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_family_acceptance_refusal_params(
    overrides: FamilyAcceptanceRefusalParamsOverrides,
) -> FamilyAcceptanceRefusalParams {
    let family = overrides
        .family
        .unwrap_or(OrchestratorFamilyIdentifier::Chain);
    FamilyAcceptanceRefusalParams {
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| build_stage_id(Default::default())),
        family,
        acceptance_source: overrides.acceptance_source.unwrap_or_else(|| {
            Box::new(build_sample_opaque_family_error(
                SampleOpaqueFamilyErrorOverrides {
                    family: Some(family),
                    code: None,
                },
            ))
        }),
    }
}

/// Builds a valid real [`CompositionRefusal`] instance from [`build_fold_composition_refusal_params`].
#[must_use]
pub fn build_composition_refusal(
    overrides: FoldCompositionRefusalParamsOverrides,
) -> CompositionRefusal {
    CompositionRefusal::try_from_fold_violation(build_fold_composition_refusal_params(overrides))
        .expect("built FoldCompositionRefusalParams satisfy fold composition refusal invariants")
}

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
