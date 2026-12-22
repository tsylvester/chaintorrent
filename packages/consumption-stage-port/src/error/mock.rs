//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for [`super`] error surface types (zero closed-enum builders, zero concrete or adapter fixture types).

#![allow(clippy::expect_used)]

use std::error::Error;

use crate::declaration::{
    ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot, ConsumptionOperationKind,
    MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS, PendingSettlementBackoffBounds,
};

use super::interface::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageError, ConsumptionStageErrorBuildError, ConsumptionStageErrorBuildErrorParts,
    ConsumptionStageErrorValidationError, ConsumptionStageMemberErrorParams,
    ConsumptionStageRefusalDetail, ConsumptionStageRefusalDetailKind,
    ConsumptionStageRefusalErrorParams, PendingSettlementCeilingFromBoundsParams,
    PendingSettlementCeilingReport, PendingSettlementCeilingReportParams, QuorumRejectionReason,
};

const DEFAULT_CEILING_ATTEMPTS_MADE: u16 = 3_u16;
const DEFAULT_CEILING_MAX_ATTEMPTS: u16 = 5_u16;
const DEFAULT_CEILING_MAX_DELAY_MILLIS: u64 = 5_000_u64;
const DEFAULT_CEILING_TOTAL_DEADLINE_MILLIS: u64 = 30_000_u64;

/// Optional field overrides for [`build_pending_settlement_ceiling_report_params`] and [`build_pending_settlement_ceiling_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PendingSettlementCeilingReportParamsOverrides {
    /// Optional replacement attempts actually made.
    pub attempts_made: Option<u16>,
    /// Optional replacement configured maximum retry attempts.
    pub max_attempts: Option<u16>,
    /// Optional replacement per-retry delay ceiling in milliseconds.
    pub max_delay_millis: Option<u64>,
    /// Optional replacement total retry deadline in milliseconds.
    pub total_deadline_millis: Option<u64>,
}

/// Builds valid [`PendingSettlementCeilingReportParams`].
#[must_use]
pub fn build_pending_settlement_ceiling_report_params(
    overrides: PendingSettlementCeilingReportParamsOverrides,
) -> PendingSettlementCeilingReportParams {
    PendingSettlementCeilingReportParams {
        attempts_made: overrides
            .attempts_made
            .unwrap_or(DEFAULT_CEILING_ATTEMPTS_MADE),
        max_attempts: overrides
            .max_attempts
            .unwrap_or(DEFAULT_CEILING_MAX_ATTEMPTS),
        max_delay_millis: overrides
            .max_delay_millis
            .unwrap_or(DEFAULT_CEILING_MAX_DELAY_MILLIS),
        total_deadline_millis: overrides
            .total_deadline_millis
            .unwrap_or(DEFAULT_CEILING_TOTAL_DEADLINE_MILLIS),
    }
}

/// Builds a validated [`PendingSettlementCeilingReport`] via [`PendingSettlementCeilingReport::try_new`].
#[must_use]
pub fn build_pending_settlement_ceiling_report(
    overrides: PendingSettlementCeilingReportParamsOverrides,
) -> PendingSettlementCeilingReport {
    PendingSettlementCeilingReport::try_new(build_pending_settlement_ceiling_report_params(
        overrides,
    ))
    .expect("built PendingSettlementCeilingReportParams satisfy declared retry and backoff bounds")
}

/// Optional field overrides for [`build_pending_settlement_ceiling_from_bounds_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PendingSettlementCeilingFromBoundsParamsOverrides {
    /// Optional replacement attempts actually made.
    pub attempts_made: Option<u16>,
}

/// Builds valid [`PendingSettlementCeilingFromBoundsParams`] borrowing a handed [`PendingSettlementBackoffBounds`].
#[must_use]
pub fn build_pending_settlement_ceiling_from_bounds_params<'a>(
    backoff_bounds: &'a PendingSettlementBackoffBounds,
    overrides: PendingSettlementCeilingFromBoundsParamsOverrides,
) -> PendingSettlementCeilingFromBoundsParams<'a> {
    PendingSettlementCeilingFromBoundsParams {
        backoff_bounds,
        attempts_made: overrides
            .attempts_made
            .unwrap_or(MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS),
    }
}

/// Optional field overrides for [`build_consumption_stage_refusal_error_params`] and [`build_consumption_stage_refusal_error`].
#[derive(Default, PartialEq, Eq)]
pub struct ConsumptionStageRefusalErrorParamsOverrides {
    /// Optional replacement concrete-independent failure disposition.
    pub disposition: Option<ConsumptionStageDisposition>,
    /// Optional replacement consumption operation kind.
    pub operation: Option<ConsumptionOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<ConsumptionFailedCapability>,
    /// Optional replacement safe recovery action.
    pub recovery_action: Option<ConsumptionRecoveryAction>,
    /// Optional replacement closed family-level refusal detail.
    pub detail: Option<ConsumptionStageRefusalDetail>,
    /// Optional replacement ordered unconsumed single-use decrypt inputs.
    pub unconsumed_single_use_inputs: Option<Vec<ConsumptionDecryptSingleUseInputs>>,
}

/// Builds valid move-only [`ConsumptionStageRefusalErrorParams`].
#[must_use]
pub fn build_consumption_stage_refusal_error_params(
    overrides: ConsumptionStageRefusalErrorParamsOverrides,
) -> ConsumptionStageRefusalErrorParams {
    ConsumptionStageRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(ConsumptionStageDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(ConsumptionOperationKind::AuthorizeAttempt),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(ConsumptionFailedCapability::QuorumAuthorization),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(ConsumptionRecoveryAction::RefreshQuorumStateView),
        detail: overrides
            .detail
            .unwrap_or(ConsumptionStageRefusalDetail::QuorumViewRejection {
                reason: QuorumRejectionReason::InsufficientFreshReachableNodes,
            }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds a validated move-only [`ConsumptionStageError`] carrying a family-level refusal detail via [`ConsumptionStageError::try_from_refusal`].
#[must_use]
pub fn build_consumption_stage_refusal_error(
    overrides: ConsumptionStageRefusalErrorParamsOverrides,
) -> ConsumptionStageError {
    ConsumptionStageError::try_from_refusal(build_consumption_stage_refusal_error_params(overrides))
        .expect(
            "built ConsumptionStageRefusalErrorParams satisfy disposition and single-use bounds",
        )
}

/// Optional field overrides for [`build_consumption_stage_member_error_params`] and [`build_consumption_stage_member_error`].
#[derive(Default)]
pub struct ConsumptionStageMemberErrorParamsOverrides {
    /// Optional replacement concrete-independent failure disposition.
    pub disposition: Option<ConsumptionStageDisposition>,
    /// Optional replacement consumption operation kind.
    pub operation: Option<ConsumptionOperationKind>,
    /// Optional replacement failed capability identifier.
    pub failed_capability: Option<ConsumptionFailedCapability>,
    /// Optional replacement safe recovery action.
    pub recovery_action: Option<ConsumptionRecoveryAction>,
    /// Optional replacement ordered unconsumed single-use decrypt inputs.
    pub unconsumed_single_use_inputs: Option<Vec<ConsumptionDecryptSingleUseInputs>>,
}

/// Builds valid move-only [`ConsumptionStageMemberErrorParams`] wrapping a handed opaque member source.
#[must_use]
pub fn build_consumption_stage_member_error_params(
    source: Box<dyn Error + Send + Sync + 'static>,
    overrides: ConsumptionStageMemberErrorParamsOverrides,
) -> ConsumptionStageMemberErrorParams {
    ConsumptionStageMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(ConsumptionStageDisposition::PreEffectFailure),
        operation: overrides
            .operation
            .unwrap_or(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(ConsumptionFailedCapability::StreamingDecryption),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(ConsumptionRecoveryAction::InspectMemberDiagnosticsAndEscalate),
        source,
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds a validated move-only [`ConsumptionStageError`] carrying a handed opaque member source via [`ConsumptionStageError::try_from_member_source`].
#[must_use]
pub fn build_consumption_stage_member_error(
    source: Box<dyn Error + Send + Sync + 'static>,
    overrides: ConsumptionStageMemberErrorParamsOverrides,
) -> ConsumptionStageError {
    ConsumptionStageError::try_from_member_source(build_consumption_stage_member_error_params(
        source, overrides,
    ))
    .expect("built ConsumptionStageMemberErrorParams satisfy disposition and single-use bounds")
}

/// Optional field overrides for [`build_consumption_stage_error_build_error_parts`].
#[derive(Default)]
pub struct ConsumptionStageErrorBuildErrorPartsOverrides {
    /// Optional replacement secret-free validation refusal reason.
    pub reason: Option<ConsumptionStageErrorValidationError>,
    /// Optional replacement ordered unconsumed single-use decrypt inputs.
    pub unconsumed_single_use_inputs: Option<Vec<ConsumptionDecryptSingleUseInputs>>,
    /// Optional replacement returned opaque member source (`Some(None)` clears, `Some(Some(err))` attaches).
    pub returned_source: Option<Option<Box<dyn Error + Send + Sync + 'static>>>,
}

/// Builds move-only [`ConsumptionStageErrorBuildErrorParts`].
#[must_use]
pub fn build_consumption_stage_error_build_error_parts(
    overrides: ConsumptionStageErrorBuildErrorPartsOverrides,
) -> ConsumptionStageErrorBuildErrorParts {
    ConsumptionStageErrorBuildErrorParts {
        reason: overrides.reason.unwrap_or(
            ConsumptionStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
                disposition: ConsumptionStageDisposition::SettledPostEffectFailure,
                detail_kind: ConsumptionStageRefusalDetailKind::ReceiptFormRefusal,
            },
        ),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
        returned_source: overrides.returned_source.flatten(),
    }
}

/// Optional field overrides for [`build_consumption_stage_error_build_error`].
#[derive(Default)]
pub struct ConsumptionStageErrorBuildErrorOverrides {
    /// Optional replacement secret-free validation refusal reason.
    pub reason: Option<ConsumptionStageErrorValidationError>,
    /// Optional replacement ordered unconsumed single-use decrypt inputs.
    pub unconsumed_single_use_inputs: Option<Vec<ConsumptionDecryptSingleUseInputs>>,
    /// Optional replacement returned opaque member source (`Some(None)` clears, `Some(Some(err))` attaches).
    pub returned_source: Option<Option<Box<dyn Error + Send + Sync + 'static>>>,
}

/// Builds a move-only [`ConsumptionStageErrorBuildError`] defaulting to a refused [`ConsumptionStageError::try_from_refusal`] construction and applying any explicit field overrides.
#[must_use]
pub fn build_consumption_stage_error_build_error(
    overrides: ConsumptionStageErrorBuildErrorOverrides,
) -> ConsumptionStageErrorBuildError {
    if overrides.reason.is_none() && overrides.returned_source.is_none() {
        return ConsumptionStageError::try_from_refusal(ConsumptionStageRefusalErrorParams {
            disposition: ConsumptionStageDisposition::SettledPostEffectFailure,
            operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
            failed_capability: ConsumptionFailedCapability::ReceiptValidation,
            recovery_action: ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
            detail: ConsumptionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ConsumptionInputSlot::CiphertextSlice,
            },
            unconsumed_single_use_inputs: overrides
                .unconsumed_single_use_inputs
                .unwrap_or_default(),
        })
        .expect_err(
            "SettledPostEffectFailure paired with ReceiptFormRefusal is refused by try_from_refusal",
        );
    }
    let parts = build_consumption_stage_error_build_error_parts(
        ConsumptionStageErrorBuildErrorPartsOverrides {
            reason: overrides.reason,
            unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs,
            returned_source: overrides.returned_source,
        },
    );
    ConsumptionStageErrorBuildError {
        reason: parts.reason,
        unconsumed_single_use_inputs: parts.unconsumed_single_use_inputs,
        returned_source: parts.returned_source,
    }
}
