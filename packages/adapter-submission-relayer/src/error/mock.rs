//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;
use submission_port::declaration::SubmissionOperationKind;
use submission_port::error::PreEffectRecoveryAction;

use super::interface::{
    RelayerSubmissionCause, RelayerSubmissionError, RelayerSubmissionErrorOutcome,
    RelayerSubmissionErrorParams, RelayerSubmissionErrorRecoverySplit, RelayerTransportStage,
};

/// Optional field overrides for [`build_relayer_submission_error_params`] and [`build_relayer_submission_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RelayerSubmissionErrorParamsOverrides {
    /// Optional replacement [`SubmissionOperationKind`] (`SubmitIntent` by default).
    pub operation: Option<SubmissionOperationKind>,
    /// Optional replacement `Option<StageIdempotencyKey>` (outer `Some` overrides presence; `None` by default).
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`RelayerSubmissionCause`] (`TransportFault` by default).
    pub cause: Option<RelayerSubmissionCause>,
    /// Optional replacement [`RelayerSubmissionErrorOutcome`] (`PreEffectFailure` with `InspectMemberDiagnostics` and no intent by default).
    pub outcome: Option<RelayerSubmissionErrorOutcome>,
}

/// Builds valid [`RelayerSubmissionErrorParams`] with deterministic secret-free defaults.
#[must_use]
pub fn build_relayer_submission_error_params(
    overrides: RelayerSubmissionErrorParamsOverrides,
) -> RelayerSubmissionErrorParams {
    RelayerSubmissionErrorParams {
        operation: overrides
            .operation
            .unwrap_or(SubmissionOperationKind::SubmitIntent),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or(None),
        cause: overrides
            .cause
            .unwrap_or(RelayerSubmissionCause::TransportFault {
                stage: RelayerTransportStage::HttpRequestWrite,
                http_status_code: Some(503_u16),
                retry_after_seconds: Some(5_u64),
                attempts_made: 1_u8,
            }),
        outcome: overrides
            .outcome
            .unwrap_or(RelayerSubmissionErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            }),
    }
}

/// Builds a real [`RelayerSubmissionError`] via [`RelayerSubmissionError::new`] and [`build_relayer_submission_error_params`].
#[must_use]
pub fn build_relayer_submission_error(
    overrides: RelayerSubmissionErrorParamsOverrides,
) -> RelayerSubmissionError {
    RelayerSubmissionError::new(build_relayer_submission_error_params(overrides))
}

/// Optional field overrides for [`build_relayer_submission_error_recovery_split`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RelayerSubmissionErrorRecoverySplitOverrides {
    /// Optional replacement `error_without_input` (defaults to a freshly built error with `unconsumed_signed_intent: None`).
    pub error_without_input: Option<RelayerSubmissionError>,
    /// Optional replacement `Option<SignedIntentProduct>` (outer `Some` overrides presence; `None` by default).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds a valid [`RelayerSubmissionErrorRecoverySplit`] with deterministic defaults.
#[must_use]
pub fn build_relayer_submission_error_recovery_split(
    overrides: RelayerSubmissionErrorRecoverySplitOverrides,
) -> RelayerSubmissionErrorRecoverySplit {
    RelayerSubmissionErrorRecoverySplit {
        error_without_input: overrides.error_without_input.unwrap_or_else(|| {
            build_relayer_submission_error(RelayerSubmissionErrorParamsOverrides::default())
        }),
        unconsumed_signed_intent: overrides.unconsumed_signed_intent.unwrap_or(None),
    }
}
