//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for [`super`] error surface types (zero closed-enum builders, zero concrete or adapter fixture types).

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;

use crate::declaration::{PublishStageInputSlotRole, PublishStageOperationKind};

use super::interface::{
    AmbiguousLiveLeaseConflictErrorParams, BoxedMemberError, PostEffectMemberErrorParams,
    PreEffectMemberErrorParams, PreEffectRefusalErrorParams, PublishStageDisposition,
    PublishStageError, PublishStageErrorBuildError, PublishStageErrorBuildErrorParts,
    PublishStageErrorCause, PublishStageErrorConstructorParams, PublishStageErrorValidationError,
    PublishStageFailedCapability, PublishStagePostEffectDisposition,
    PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
    PublishStageRecoveryAction, PublishStageRefusalDetail, PublishStageRefusalDetailKind,
    PublishStageSettledOrValueDisposition, PublishStageSettledRefusalDetail,
    PublishStageSingleUseInput, SettledRefusalErrorParams,
};

/// Optional field overrides for [`build_publish_stage_error_constructor_params`].
#[derive(Default)]
pub struct PublishStageErrorConstructorParamsOverrides {
    /// Optional replacement concrete-independent failure disposition.
    pub disposition: Option<PublishStageDisposition>,
    /// Optional replacement publish-stage operation kind.
    pub operation: Option<PublishStageOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<PublishStageFailedCapability>,
    /// Optional replacement safe recovery action.
    pub recovery_action: Option<PublishStageRecoveryAction>,
    /// Optional replacement boundary error cause.
    pub cause: Option<PublishStageErrorCause>,
    /// Optional replacement ordered unconsumed single-use publisher inputs.
    pub unconsumed_single_use_inputs: Option<Vec<PublishStageSingleUseInput>>,
}

/// Builds valid move-only [`PublishStageErrorConstructorParams`].
#[must_use]
pub fn build_publish_stage_error_constructor_params(
    overrides: PublishStageErrorConstructorParamsOverrides,
) -> PublishStageErrorConstructorParams {
    PublishStageErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PublishStageDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(PublishStageOperationKind::PublishDeployment),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(PublishStageFailedCapability::ReceiptValidation),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(PublishStageRecoveryAction::AlignPlanDeclarationAndRetry),
        cause: overrides.cause.unwrap_or(PublishStageErrorCause::Refusal(
            PublishStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::DeploymentAllocation,
            },
        )),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_pre_effect_refusal_error_params`] and [`build_publish_stage_refusal_error`].
#[derive(Default)]
pub struct PreEffectRefusalErrorParamsOverrides {
    /// Optional replacement narrowed pre-effect disposition.
    pub disposition: Option<PublishStagePreEffectDisposition>,
    /// Optional replacement publish-stage operation kind.
    pub operation: Option<PublishStageOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<PublishStageFailedCapability>,
    /// Optional replacement safe recovery action.
    pub recovery_action: Option<PublishStageRecoveryAction>,
    /// Optional replacement narrowed pre-effect refusal detail.
    pub detail: Option<PublishStagePreEffectRefusalDetail>,
    /// Optional replacement ordered unconsumed single-use publisher inputs.
    pub unconsumed_single_use_inputs: Option<Vec<PublishStageSingleUseInput>>,
}

/// Builds valid move-only [`PreEffectRefusalErrorParams`].
#[must_use]
pub fn build_pre_effect_refusal_error_params(
    overrides: PreEffectRefusalErrorParamsOverrides,
) -> PreEffectRefusalErrorParams {
    PreEffectRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PublishStagePreEffectDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(PublishStageOperationKind::PublishDeployment),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(PublishStageFailedCapability::ReceiptValidation),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(PublishStageRecoveryAction::AlignPlanDeclarationAndRetry),
        detail: overrides.detail.unwrap_or(
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::DeploymentAllocation,
            },
        ),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_settled_refusal_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettledRefusalErrorParamsOverrides {
    /// Optional replacement narrowed settled-or-value disposition.
    pub disposition: Option<PublishStageSettledOrValueDisposition>,
    /// Optional replacement publish-stage operation kind.
    pub operation: Option<PublishStageOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<PublishStageFailedCapability>,
    /// Optional replacement safe recovery action.
    pub recovery_action: Option<PublishStageRecoveryAction>,
    /// Optional replacement narrowed settled refusal detail.
    pub detail: Option<PublishStageSettledRefusalDetail>,
}

/// Builds valid move-only [`SettledRefusalErrorParams`].
#[must_use]
pub fn build_settled_refusal_error_params(
    overrides: SettledRefusalErrorParamsOverrides,
) -> SettledRefusalErrorParams {
    SettledRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PublishStageSettledOrValueDisposition::SettledPostEffect),
        operation: overrides
            .operation
            .unwrap_or(PublishStageOperationKind::PublishDeployment),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(PublishStageFailedCapability::IdempotencyCustody),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(PublishStageRecoveryAction::ReconcileInFlightPublicationLease),
        detail: overrides.detail.unwrap_or_else(|| {
            PublishStageSettledRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            }
        }),
    }
}

/// Optional field overrides for [`build_ambiguous_live_lease_conflict_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AmbiguousLiveLeaseConflictErrorParamsOverrides {
    /// Optional replacement publish-stage operation kind.
    pub operation: Option<PublishStageOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<PublishStageFailedCapability>,
    /// Optional replacement safe recovery action.
    pub recovery_action: Option<PublishStageRecoveryAction>,
}

/// Builds valid move-only [`AmbiguousLiveLeaseConflictErrorParams`].
#[must_use]
pub fn build_ambiguous_live_lease_conflict_error_params(
    overrides: AmbiguousLiveLeaseConflictErrorParamsOverrides,
) -> AmbiguousLiveLeaseConflictErrorParams {
    AmbiguousLiveLeaseConflictErrorParams {
        operation: overrides
            .operation
            .unwrap_or(PublishStageOperationKind::PublishDeployment),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(PublishStageFailedCapability::IdempotencyCustody),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(PublishStageRecoveryAction::ReconcileInFlightPublicationLease),
    }
}

/// Optional field overrides for [`build_pre_effect_member_error_params`] and [`build_publish_stage_member_error`].
#[derive(Default)]
pub struct PreEffectMemberErrorParamsOverrides {
    /// Optional replacement narrowed pre-effect disposition.
    pub disposition: Option<PublishStagePreEffectDisposition>,
    /// Optional replacement publish-stage operation kind.
    pub operation: Option<PublishStageOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<PublishStageFailedCapability>,
    /// Optional replacement safe recovery action.
    pub recovery_action: Option<PublishStageRecoveryAction>,
    /// Optional replacement ordered unconsumed single-use publisher inputs.
    pub unconsumed_single_use_inputs: Option<Vec<PublishStageSingleUseInput>>,
}

/// Builds valid move-only [`PreEffectMemberErrorParams`] wrapping a handed opaque [`BoxedMemberError`].
#[must_use]
pub fn build_pre_effect_member_error_params(
    source: BoxedMemberError,
    overrides: PreEffectMemberErrorParamsOverrides,
) -> PreEffectMemberErrorParams {
    PreEffectMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PublishStagePreEffectDisposition::PreEffectFailure),
        operation: overrides
            .operation
            .unwrap_or(PublishStageOperationKind::DerivePublisherKeys),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(PublishStageFailedCapability::PublisherKeyDerivation),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate),
        source,
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_post_effect_member_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PostEffectMemberErrorParamsOverrides {
    /// Optional replacement narrowed post-effect disposition.
    pub disposition: Option<PublishStagePostEffectDisposition>,
    /// Optional replacement publish-stage operation kind.
    pub operation: Option<PublishStageOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<PublishStageFailedCapability>,
    /// Optional replacement safe recovery action.
    pub recovery_action: Option<PublishStageRecoveryAction>,
}

/// Builds valid move-only [`PostEffectMemberErrorParams`] wrapping a handed opaque [`BoxedMemberError`].
#[must_use]
pub fn build_post_effect_member_error_params(
    source: BoxedMemberError,
    overrides: PostEffectMemberErrorParamsOverrides,
) -> PostEffectMemberErrorParams {
    PostEffectMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PublishStagePostEffectDisposition::SettledPostEffect),
        operation: overrides
            .operation
            .unwrap_or(PublishStageOperationKind::PublishDeployment),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(PublishStageFailedCapability::MetadataAndSidecarRegistration),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate),
        source,
    }
}

/// Builds a valid move-only [`PublishStageError`] carrying a pre-effect family-level refusal detail via [`PublishStageError::from_pre_effect_refusal`].
#[must_use]
pub fn build_publish_stage_refusal_error(
    overrides: PreEffectRefusalErrorParamsOverrides,
) -> PublishStageError {
    PublishStageError::from_pre_effect_refusal(build_pre_effect_refusal_error_params(overrides))
}

/// Builds a valid move-only [`PublishStageError`] carrying a handed opaque [`BoxedMemberError`] via [`PublishStageError::from_pre_effect_member_source`].
#[must_use]
pub fn build_publish_stage_member_error(
    source: BoxedMemberError,
    overrides: PreEffectMemberErrorParamsOverrides,
) -> PublishStageError {
    PublishStageError::from_pre_effect_member_source(build_pre_effect_member_error_params(
        source, overrides,
    ))
}

/// Optional field overrides for [`build_publish_stage_error_build_error_parts`].
#[derive(Default)]
pub struct PublishStageErrorBuildErrorPartsOverrides {
    /// Optional replacement secret-free validation refusal reason.
    pub reason: Option<PublishStageErrorValidationError>,
    /// Optional replacement ordered unconsumed single-use publisher inputs.
    pub unconsumed_single_use_inputs: Option<Vec<PublishStageSingleUseInput>>,
    /// Optional replacement returned opaque member source (`Some(None)` clears, `Some(Some(err))` attaches).
    pub returned_source: Option<Option<BoxedMemberError>>,
}

/// Builds valid move-only [`PublishStageErrorBuildErrorParts`].
#[must_use]
pub fn build_publish_stage_error_build_error_parts(
    overrides: PublishStageErrorBuildErrorPartsOverrides,
) -> PublishStageErrorBuildErrorParts {
    PublishStageErrorBuildErrorParts {
        reason: overrides.reason.unwrap_or(
            PublishStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
                disposition: PublishStageDisposition::SettledPostEffectFailure,
                detail_kind: PublishStageRefusalDetailKind::ReceiptFormRefusal,
            },
        ),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
        returned_source: overrides.returned_source.flatten(),
    }
}

/// Optional field overrides for [`build_publish_stage_error_build_error`].
#[derive(Default)]
pub struct PublishStageErrorBuildErrorOverrides {
    /// Optional replacement secret-free validation refusal reason.
    pub reason: Option<PublishStageErrorValidationError>,
    /// Optional replacement ordered unconsumed single-use publisher inputs.
    pub unconsumed_single_use_inputs: Option<Vec<PublishStageSingleUseInput>>,
    /// Optional replacement returned opaque member source (`Some(None)` clears, `Some(Some(err))` attaches).
    pub returned_source: Option<Option<BoxedMemberError>>,
}

/// Builds a valid move-only [`PublishStageErrorBuildError`] via [`PublishStageErrorBuildError::from_parts`].
#[must_use]
pub fn build_publish_stage_error_build_error(
    overrides: PublishStageErrorBuildErrorOverrides,
) -> PublishStageErrorBuildError {
    PublishStageErrorBuildError::from_parts(build_publish_stage_error_build_error_parts(
        PublishStageErrorBuildErrorPartsOverrides {
            reason: overrides.reason,
            unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs,
            returned_source: overrides.returned_source,
        },
    ))
}
