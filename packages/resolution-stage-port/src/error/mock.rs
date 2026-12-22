//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for [`super`] error surface types (zero closed-enum builders, zero concrete or adapter fixture types).

#![allow(clippy::expect_used)]

use std::error::Error;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, build_deployment_id, build_parameter_set_digest,
    build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH,
    build_ct_merkle_512_root,
};

use crate::declaration::{
    ResolutionOperatingMode, ResolutionSourceStage, ResolutionStageInputSlot,
    ResolutionStageOperationKind, ResolutionStageUnconsumedSingleUseInputs,
};

use super::interface::{
    CompetingRootsReport, CompetingRootsReportParams, ResolutionFailedCapability,
    ResolutionRecoveryAction, ResolutionStageDisposition, ResolutionStageError,
    ResolutionStageErrorBuildError, ResolutionStageErrorBuildErrorParts,
    ResolutionStageErrorValidationError, ResolutionStageMemberErrorParams,
    ResolutionStageRefusalDetail, ResolutionStageRefusalDetailKind,
    ResolutionStageRefusalErrorParams, SetMatchMismatchReport, SetMatchMismatchReportParams,
    SourceExhaustionReport, SourceExhaustionReportParams,
};

const DEFAULT_HEDGE_DELAY_MILLIS: u64 = 500_u64;
const DEFAULT_GRANT_WAIT_BUDGET_MILLIS: u64 = 5_000_u64;
const DEFAULT_FIRST_COMPETING_ROOT_BYTE: u8 = 0x11_u8;
const DEFAULT_SECOND_COMPETING_ROOT_BYTE: u8 = 0x22_u8;
const DEFAULT_HELD_PARAMETER_SET_BYTE: u8 = 0x33_u8;
const DEFAULT_GRANTED_PARAMETER_SET_BYTE: u8 = 0x44_u8;

/// Optional field overrides for [`build_source_exhaustion_report_params`] and [`build_source_exhaustion_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SourceExhaustionReportParamsOverrides {
    /// Optional replacement operating mode.
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Optional replacement last attempted resolution source stage.
    pub last_attempted_stage: Option<ResolutionSourceStage>,
    /// Optional replacement per-source hedge delay in milliseconds.
    pub hedge_delay_millis: Option<u64>,
    /// Optional replacement optional bounded grant-wait budget in milliseconds (`Some(None)` clears).
    pub bounded_grant_wait_millis: Option<Option<u64>>,
    /// Optional replacement `request_left_pending` flag.
    pub request_left_pending: Option<bool>,
    /// Optional replacement `acquisition_running` flag.
    pub acquisition_running: Option<bool>,
}

/// Builds valid [`SourceExhaustionReportParams`] defaulting to a valid `DefaultHedged` exhaustion state.
#[must_use]
pub fn build_source_exhaustion_report_params(
    overrides: SourceExhaustionReportParamsOverrides,
) -> SourceExhaustionReportParams {
    SourceExhaustionReportParams {
        operating_mode: overrides
            .operating_mode
            .unwrap_or(ResolutionOperatingMode::DefaultHedged),
        last_attempted_stage: overrides
            .last_attempted_stage
            .unwrap_or(ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant),
        hedge_delay_millis: overrides
            .hedge_delay_millis
            .unwrap_or(DEFAULT_HEDGE_DELAY_MILLIS),
        bounded_grant_wait_millis: overrides
            .bounded_grant_wait_millis
            .unwrap_or(Some(DEFAULT_GRANT_WAIT_BUDGET_MILLIS)),
        request_left_pending: overrides.request_left_pending.unwrap_or(true),
        acquisition_running: overrides.acquisition_running.unwrap_or(true),
    }
}

/// Builds a validated [`SourceExhaustionReport`] via [`SourceExhaustionReport::try_new`].
#[must_use]
pub fn build_source_exhaustion_report(
    overrides: SourceExhaustionReportParamsOverrides,
) -> SourceExhaustionReport {
    SourceExhaustionReport::try_new(build_source_exhaustion_report_params(overrides))
        .expect("built SourceExhaustionReportParams satisfy PR-03 and SI-20 exhaustion invariants")
}

/// Optional field overrides for [`build_competing_roots_report_params`] and [`build_competing_roots_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompetingRootsReportParamsOverrides {
    /// Optional replacement ordered list of distinct competing `CtMerkle512Root` values.
    pub competing_roots: Option<Vec<CtMerkle512Root>>,
}

/// Builds valid [`CompetingRootsReportParams`] with two distinct upstream `CtMerkle512Root` values.
#[must_use]
pub fn build_competing_roots_report_params(
    overrides: CompetingRootsReportParamsOverrides,
) -> CompetingRootsReportParams {
    CompetingRootsReportParams {
        competing_roots: overrides.competing_roots.unwrap_or_else(|| {
            vec![
                build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                    bytes: Some([DEFAULT_FIRST_COMPETING_ROOT_BYTE; MERKLE_ROOT_BYTE_LENGTH]),
                }),
                build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                    bytes: Some([DEFAULT_SECOND_COMPETING_ROOT_BYTE; MERKLE_ROOT_BYTE_LENGTH]),
                }),
            ]
        }),
    }
}

/// Builds a validated [`CompetingRootsReport`] via [`CompetingRootsReport::try_new`].
#[must_use]
pub fn build_competing_roots_report(
    overrides: CompetingRootsReportParamsOverrides,
) -> CompetingRootsReport {
    CompetingRootsReport::try_new(build_competing_roots_report_params(overrides))
        .expect("built CompetingRootsReportParams satisfy PR-09 count and distinctness invariants")
}

/// Optional field overrides for [`build_set_match_mismatch_report_params`] and [`build_set_match_mismatch_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SetMatchMismatchReportParamsOverrides {
    /// Optional replacement universal plaintext asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement held deployment identifier.
    pub held_deployment_id: Option<DeploymentId>,
    /// Optional replacement held parameter set digest.
    pub held_parameter_set: Option<ParameterSetDigest>,
    /// Optional replacement granted parameter set digest.
    pub granted_parameter_set: Option<ParameterSetDigest>,
}

/// Builds valid [`SetMatchMismatchReportParams`] with distinct held and granted parameter set digests.
#[must_use]
pub fn build_set_match_mismatch_report_params(
    overrides: SetMatchMismatchReportParamsOverrides,
) -> SetMatchMismatchReportParams {
    SetMatchMismatchReportParams {
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        held_deployment_id: overrides.held_deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        held_parameter_set: overrides.held_parameter_set.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
                view: Some(build_parameter_set_digest_view(
                    ParameterSetDigestViewOverrides {
                        bytes: Some([DEFAULT_HELD_PARAMETER_SET_BYTE; BYTES64_IDENTIFIER_BYTES]),
                    },
                )),
                ..Default::default()
            })
        }),
        granted_parameter_set: overrides.granted_parameter_set.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
                view: Some(build_parameter_set_digest_view(
                    ParameterSetDigestViewOverrides {
                        bytes: Some([DEFAULT_GRANTED_PARAMETER_SET_BYTE; BYTES64_IDENTIFIER_BYTES]),
                    },
                )),
                ..Default::default()
            })
        }),
    }
}

/// Builds a validated [`SetMatchMismatchReport`] via [`SetMatchMismatchReport::try_new`].
#[must_use]
pub fn build_set_match_mismatch_report(
    overrides: SetMatchMismatchReportParamsOverrides,
) -> SetMatchMismatchReport {
    SetMatchMismatchReport::try_new(build_set_match_mismatch_report_params(overrides))
        .expect("built SetMatchMismatchReportParams carry distinct held and granted parameter sets")
}

/// Optional field overrides for [`build_resolution_stage_refusal_error_params`] and [`build_resolution_stage_refusal_error`].
#[derive(Default, PartialEq, Eq)]
pub struct ResolutionStageRefusalErrorParamsOverrides {
    /// Optional replacement concrete-independent failure disposition.
    pub disposition: Option<ResolutionStageDisposition>,
    /// Optional replacement active operating mode.
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Optional replacement active stage operation kind.
    pub operation_kind: Option<ResolutionStageOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<ResolutionFailedCapability>,
    /// Optional replacement safe recovery action.
    pub recovery_action: Option<ResolutionRecoveryAction>,
    /// Optional replacement closed family-level refusal detail.
    pub detail: Option<ResolutionStageRefusalDetail>,
    /// Optional replacement unconsumed move-only single-use resolution inputs.
    pub unconsumed_single_use_inputs: Option<ResolutionStageUnconsumedSingleUseInputs>,
}

/// Builds valid move-only [`ResolutionStageRefusalErrorParams`].
#[must_use]
pub fn build_resolution_stage_refusal_error_params(
    overrides: ResolutionStageRefusalErrorParamsOverrides,
) -> ResolutionStageRefusalErrorParams {
    ResolutionStageRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(ResolutionStageDisposition::ValueRefusal),
        operating_mode: overrides
            .operating_mode
            .unwrap_or(ResolutionOperatingMode::DefaultHedged),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(ResolutionStageOperationKind::ResolvePackage),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(ResolutionFailedCapability::HedgedSourceResolution),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(ResolutionRecoveryAction::KeepRequestPendingAndAwaitAcquisition),
        detail: overrides.detail.unwrap_or_else(|| {
            ResolutionStageRefusalDetail::AllSourcesExhausted {
                report: build_source_exhaustion_report(
                    SourceExhaustionReportParamsOverrides::default(),
                ),
            }
        }),
        unconsumed_single_use_inputs: overrides
            .unconsumed_single_use_inputs
            .unwrap_or_else(ResolutionStageUnconsumedSingleUseInputs::empty),
    }
}

/// Builds a validated move-only [`ResolutionStageError`] carrying a family-level refusal detail via [`ResolutionStageError::try_from_refusal`].
#[must_use]
pub fn build_resolution_stage_refusal_error(
    overrides: ResolutionStageRefusalErrorParamsOverrides,
) -> ResolutionStageError {
    ResolutionStageError::try_from_refusal(build_resolution_stage_refusal_error_params(overrides))
        .expect("built ResolutionStageRefusalErrorParams satisfy disposition and single-use bounds")
}

/// Optional field overrides for [`build_resolution_stage_member_error_params`] and [`build_resolution_stage_member_error`].
#[derive(Default)]
pub struct ResolutionStageMemberErrorParamsOverrides {
    /// Optional replacement concrete-independent failure disposition.
    pub disposition: Option<ResolutionStageDisposition>,
    /// Optional replacement active operating mode.
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Optional replacement active stage operation kind.
    pub operation_kind: Option<ResolutionStageOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<ResolutionFailedCapability>,
    /// Optional replacement safe recovery action.
    pub recovery_action: Option<ResolutionRecoveryAction>,
    /// Optional replacement unconsumed move-only single-use resolution inputs.
    pub unconsumed_single_use_inputs: Option<ResolutionStageUnconsumedSingleUseInputs>,
}

/// Builds valid move-only [`ResolutionStageMemberErrorParams`] wrapping a handed opaque member source.
#[must_use]
pub fn build_resolution_stage_member_error_params(
    source: Box<dyn Error + Send + Sync + 'static>,
    overrides: ResolutionStageMemberErrorParamsOverrides,
) -> ResolutionStageMemberErrorParams {
    ResolutionStageMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(ResolutionStageDisposition::PreEffectFailure),
        operating_mode: overrides
            .operating_mode
            .unwrap_or(ResolutionOperatingMode::DefaultHedged),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(ResolutionFailedCapability::GrantRequestBatching),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(ResolutionRecoveryAction::InspectMemberDiagnosticsAndEscalate),
        source,
        unconsumed_single_use_inputs: overrides
            .unconsumed_single_use_inputs
            .unwrap_or_else(ResolutionStageUnconsumedSingleUseInputs::empty),
    }
}

/// Builds a validated move-only [`ResolutionStageError`] carrying a handed opaque member source via [`ResolutionStageError::try_from_member_source`].
#[must_use]
pub fn build_resolution_stage_member_error(
    source: Box<dyn Error + Send + Sync + 'static>,
    overrides: ResolutionStageMemberErrorParamsOverrides,
) -> ResolutionStageError {
    ResolutionStageError::try_from_member_source(build_resolution_stage_member_error_params(
        source, overrides,
    ))
    .expect("built ResolutionStageMemberErrorParams satisfy disposition and single-use bounds")
}

/// Optional field overrides for [`build_resolution_stage_error_build_error_parts`].
#[derive(Default)]
pub struct ResolutionStageErrorBuildErrorPartsOverrides {
    /// Optional replacement secret-free validation refusal reason.
    pub reason: Option<ResolutionStageErrorValidationError>,
    /// Optional replacement unconsumed move-only single-use resolution inputs.
    pub unconsumed_single_use_inputs: Option<ResolutionStageUnconsumedSingleUseInputs>,
    /// Optional replacement returned opaque member source (`Some(None)` clears, `Some(Some(err))` attaches).
    pub returned_source: Option<Option<Box<dyn Error + Send + Sync + 'static>>>,
}

/// Builds move-only [`ResolutionStageErrorBuildErrorParts`].
#[must_use]
pub fn build_resolution_stage_error_build_error_parts(
    overrides: ResolutionStageErrorBuildErrorPartsOverrides,
) -> ResolutionStageErrorBuildErrorParts {
    ResolutionStageErrorBuildErrorParts {
        reason: overrides.reason.unwrap_or(
            ResolutionStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
                disposition: ResolutionStageDisposition::SettledPostEffectFailure,
                detail_kind: ResolutionStageRefusalDetailKind::ReceiptFormRefusal,
            },
        ),
        unconsumed_single_use_inputs: overrides
            .unconsumed_single_use_inputs
            .unwrap_or_else(ResolutionStageUnconsumedSingleUseInputs::empty),
        returned_source: overrides.returned_source.flatten(),
    }
}

/// Optional field overrides for [`build_resolution_stage_error_build_error`].
#[derive(Default)]
pub struct ResolutionStageErrorBuildErrorOverrides {
    /// Optional replacement secret-free validation refusal reason.
    pub reason: Option<ResolutionStageErrorValidationError>,
    /// Optional replacement unconsumed move-only single-use resolution inputs.
    pub unconsumed_single_use_inputs: Option<ResolutionStageUnconsumedSingleUseInputs>,
    /// Optional replacement returned opaque member source (`Some(None)` clears, `Some(Some(err))` attaches).
    pub returned_source: Option<Option<Box<dyn Error + Send + Sync + 'static>>>,
}

/// Builds a move-only [`ResolutionStageErrorBuildError`] defaulting to a refused [`ResolutionStageError::try_from_refusal`] construction and applying any explicit field overrides.
#[must_use]
pub fn build_resolution_stage_error_build_error(
    overrides: ResolutionStageErrorBuildErrorOverrides,
) -> ResolutionStageErrorBuildError {
    if overrides.reason.is_none() && overrides.returned_source.is_none() {
        return ResolutionStageError::try_from_refusal(ResolutionStageRefusalErrorParams {
            disposition: ResolutionStageDisposition::SettledPostEffectFailure,
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            operation_kind: ResolutionStageOperationKind::ResolvePackage,
            failed_capability: ResolutionFailedCapability::ReceiptValidation,
            recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
            detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ResolutionStageInputSlot::PackageRequest,
            },
            unconsumed_single_use_inputs: overrides
                .unconsumed_single_use_inputs
                .unwrap_or_else(ResolutionStageUnconsumedSingleUseInputs::empty),
        })
        .expect_err(
            "SettledPostEffectFailure paired with ReceiptFormRefusal is refused by try_from_refusal",
        );
    }
    let parts = build_resolution_stage_error_build_error_parts(
        ResolutionStageErrorBuildErrorPartsOverrides {
            reason: overrides.reason,
            unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs,
            returned_source: overrides.returned_source,
        },
    );
    ResolutionStageErrorBuildError {
        reason: parts.reason,
        unconsumed_single_use_inputs: parts.unconsumed_single_use_inputs,
        returned_source: parts.returned_source,
    }
}
