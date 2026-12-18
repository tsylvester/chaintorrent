//! Reusable `test-support` builders for `IdempotencyStoreErrorRejectedError`, `IdempotencyStoreError` constructor and total-arm parameter structs, `IdempotencyStoreError`, and `IdempotencyStoreErrorSplit` in [`super`].

use crate::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    ObservedSettlementOutcomeRecord, SingleUseCustodySlot,
    build_observed_settlement_outcome_record, build_single_use_custody_slot,
};

use super::interface::{
    BoxedMemberError, IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorBuildReason, IdempotencyStoreErrorConstructorParams,
    IdempotencyStoreErrorRejectedError, IdempotencyStoreErrorRejectedParams,
    IdempotencyStoreErrorSplit, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreRefusalDetail, IdempotencyStoreSlotKind, PostCustodyEmittedOutputRefusalParams,
    PostCustodyMemberErrorParams, PreCustodyMemberErrorParams, PreCustodyReceiptRefusalErrorParams,
    PreCustodyRefusalErrorParams, ReceiptFormRefusalContext, RecoveredSingleUseInputs,
    ReplayedFailureErrorParams,
};
use super::mock_lease_and_receipt::build_receipt_form_refusal_context;
use super::mock_recovery::{
    build_idempotency_store_cause, build_recovered_single_use_inputs,
    build_sample_idempotency_member_error,
};
use super::mock_settled_and_refusal_detail::build_idempotency_store_pre_custody_refusal;

/// Optional field overrides for [`build_idempotency_store_error_rejected_params`] and [`build_idempotency_store_error_rejected_error`].
#[derive(Default)]
pub struct IdempotencyStoreErrorRejectedParamsOverrides {
    /// Optional replacement [`IdempotencyStoreErrorBuildReason`].
    pub reason: Option<IdempotencyStoreErrorBuildReason>,
    /// Optional replacement `unconsumed_single_use_slots`.
    pub unconsumed_single_use_slots: Option<Vec<SingleUseCustodySlot>>,
}

/// Alias for [`IdempotencyStoreErrorRejectedParamsOverrides`].
pub type IdempotencyStoreErrorRejectedErrorOverrides = IdempotencyStoreErrorRejectedParamsOverrides;

/// Builds a valid move-only [`IdempotencyStoreErrorRejectedParams`].
#[must_use]
pub fn build_idempotency_store_error_rejected_params(
    overrides: IdempotencyStoreErrorRejectedParamsOverrides,
) -> IdempotencyStoreErrorRejectedParams {
    let slots = overrides
        .unconsumed_single_use_slots
        .unwrap_or_else(|| vec![build_single_use_custody_slot(Default::default())]);
    let default_count = slots.len().max(1);
    let reason = overrides.reason.unwrap_or(
        IdempotencyStoreErrorBuildReason::SingleUseRecoveryForbiddenForDisposition {
            disposition: IdempotencyStoreDisposition::SettledPostEffectFailure,
            slot_count: default_count,
        },
    );
    IdempotencyStoreErrorRejectedParams {
        reason,
        unconsumed_single_use_slots: slots,
    }
}

/// Builds a valid move-only [`IdempotencyStoreErrorRejectedError`].
#[must_use]
pub fn build_idempotency_store_error_rejected_error(
    overrides: IdempotencyStoreErrorRejectedErrorOverrides,
) -> IdempotencyStoreErrorRejectedError {
    let params = build_idempotency_store_error_rejected_params(overrides);
    IdempotencyStoreErrorRejectedError {
        reason: params.reason,
        unconsumed_single_use_slots: params.unconsumed_single_use_slots,
    }
}

/// Optional field overrides for [`build_idempotency_store_error_constructor_params`] and [`build_idempotency_store_error`].
#[derive(Default)]
pub struct IdempotencyStoreErrorConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyStoreDisposition`].
    pub disposition: Option<IdempotencyStoreDisposition>,
    /// Optional replacement [`IdempotencyStoreOperationKind`].
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional explicit `Option<IdempotencyStoreIdentifier>`.
    pub member_identifier: Option<Option<IdempotencyStoreIdentifier>>,
    /// Optional replacement [`IdempotencyStoreCause`].
    pub cause: Option<IdempotencyStoreCause>,
    /// Optional replacement `unconsumed_single_use_slots`.
    pub unconsumed_single_use_slots: Option<Vec<SingleUseCustodySlot>>,
}

/// Alias for [`IdempotencyStoreErrorConstructorParamsOverrides`].
pub type IdempotencyStoreErrorOverrides = IdempotencyStoreErrorConstructorParamsOverrides;

/// Builds [`IdempotencyStoreErrorConstructorParams`], aligning unspecified `operation_kind` with any `ReceiptFormRefusal` cause.
#[must_use]
pub fn build_idempotency_store_error_constructor_params(
    overrides: IdempotencyStoreErrorConstructorParamsOverrides,
) -> IdempotencyStoreErrorConstructorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(IdempotencyStoreDisposition::ValueRefusal);
    let cause = overrides.cause.unwrap_or_else(|| match disposition {
        IdempotencyStoreDisposition::ValueRefusal
        | IdempotencyStoreDisposition::PreEffectFailure => {
            build_idempotency_store_cause(Default::default())
        }
        IdempotencyStoreDisposition::SettledPostEffectFailure
        | IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            let boxed: BoxedMemberError =
                Box::new(build_sample_idempotency_member_error(Default::default()));
            IdempotencyStoreCause::MemberSource(boxed)
        }
    });
    let default_operation = match &cause {
        IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(ctx),
        ) => ctx.operation_kind,
        IdempotencyStoreCause::MemberSource(_)
        | IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_)
            | IdempotencyStoreRefusalDetail::ReplayedFailure(_),
        ) => IdempotencyStoreOperationKind::AcquireStageLease,
    };
    IdempotencyStoreErrorConstructorParams {
        disposition,
        operation_kind: overrides.operation_kind.unwrap_or(default_operation),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(IdempotencyStoreIdentifier::Redb)),
        cause,
        unconsumed_single_use_slots: overrides.unconsumed_single_use_slots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_pre_custody_member_error_params`].
#[derive(Default)]
pub struct PreCustodyMemberErrorParamsOverrides {
    /// Optional replacement [`IdempotencyStorePreCustodyDisposition`].
    pub disposition: Option<IdempotencyStorePreCustodyDisposition>,
    /// Optional replacement [`IdempotencyStoreOperationKind`].
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional explicit `Option<IdempotencyStoreIdentifier>`.
    pub member_identifier: Option<Option<IdempotencyStoreIdentifier>>,
    /// Optional replacement [`BoxedMemberError`].
    pub source: Option<BoxedMemberError>,
    /// Optional replacement `unconsumed_single_use_slots`.
    pub unconsumed_single_use_slots: Option<Vec<SingleUseCustodySlot>>,
}

/// Builds a valid move-only [`PreCustodyMemberErrorParams`].
#[must_use]
pub fn build_pre_custody_member_error_params(
    overrides: PreCustodyMemberErrorParamsOverrides,
) -> PreCustodyMemberErrorParams {
    let source = overrides.source.unwrap_or_else(|| {
        let boxed: BoxedMemberError =
            Box::new(build_sample_idempotency_member_error(Default::default()));
        boxed
    });
    PreCustodyMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(IdempotencyStoreIdentifier::Redb)),
        source,
        unconsumed_single_use_slots: overrides.unconsumed_single_use_slots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_pre_custody_receipt_refusal_error_params`].
#[derive(Default)]
pub struct PreCustodyReceiptRefusalErrorParamsOverrides {
    /// Optional replacement [`IdempotencyStorePreCustodyDisposition`].
    pub disposition: Option<IdempotencyStorePreCustodyDisposition>,
    /// Optional explicit `Option<IdempotencyStoreIdentifier>`.
    pub member_identifier: Option<Option<IdempotencyStoreIdentifier>>,
    /// Optional replacement [`ReceiptFormRefusalContext`].
    pub receipt_refusal: Option<ReceiptFormRefusalContext>,
    /// Optional replacement `unconsumed_single_use_slots`.
    pub unconsumed_single_use_slots: Option<Vec<SingleUseCustodySlot>>,
}

/// Builds a valid move-only [`PreCustodyReceiptRefusalErrorParams`].
#[must_use]
pub fn build_pre_custody_receipt_refusal_error_params(
    overrides: PreCustodyReceiptRefusalErrorParamsOverrides,
) -> PreCustodyReceiptRefusalErrorParams {
    PreCustodyReceiptRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdempotencyStorePreCustodyDisposition::ValueRefusal),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(IdempotencyStoreIdentifier::Redb)),
        receipt_refusal: overrides
            .receipt_refusal
            .unwrap_or_else(|| build_receipt_form_refusal_context(Default::default())),
        unconsumed_single_use_slots: overrides.unconsumed_single_use_slots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_pre_custody_refusal_error_params`].
#[derive(Default)]
pub struct PreCustodyRefusalErrorParamsOverrides {
    /// Optional replacement [`IdempotencyStorePreCustodyDisposition`].
    pub disposition: Option<IdempotencyStorePreCustodyDisposition>,
    /// Optional replacement [`IdempotencyStoreOperationKind`].
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional explicit `Option<IdempotencyStoreIdentifier>`.
    pub member_identifier: Option<Option<IdempotencyStoreIdentifier>>,
    /// Optional replacement [`IdempotencyStorePreCustodyRefusal`].
    pub refusal: Option<IdempotencyStorePreCustodyRefusal>,
    /// Optional replacement `unconsumed_single_use_slots`.
    pub unconsumed_single_use_slots: Option<Vec<SingleUseCustodySlot>>,
}

/// Builds a valid move-only [`PreCustodyRefusalErrorParams`].
#[must_use]
pub fn build_pre_custody_refusal_error_params(
    overrides: PreCustodyRefusalErrorParamsOverrides,
) -> PreCustodyRefusalErrorParams {
    PreCustodyRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdempotencyStorePreCustodyDisposition::ValueRefusal),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(IdempotencyStoreIdentifier::Redb)),
        refusal: overrides
            .refusal
            .unwrap_or_else(|| build_idempotency_store_pre_custody_refusal(Default::default())),
        unconsumed_single_use_slots: overrides.unconsumed_single_use_slots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_replayed_failure_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayedFailureErrorParamsOverrides {
    /// Optional replacement [`IdempotencyStorePreCustodyDisposition`].
    pub disposition: Option<IdempotencyStorePreCustodyDisposition>,
    /// Optional replacement [`IdempotencyStoreOperationKind`].
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional explicit `Option<IdempotencyStoreIdentifier>`.
    pub member_identifier: Option<Option<IdempotencyStoreIdentifier>>,
    /// Optional replacement [`ObservedSettlementOutcomeRecord`].
    pub observed_outcome: Option<ObservedSettlementOutcomeRecord>,
}

/// Builds a valid [`ReplayedFailureErrorParams`].
#[must_use]
pub fn build_replayed_failure_error_params(
    overrides: ReplayedFailureErrorParamsOverrides,
) -> ReplayedFailureErrorParams {
    ReplayedFailureErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdempotencyStorePreCustodyDisposition::ValueRefusal),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(IdempotencyStoreIdentifier::Redb)),
        observed_outcome: overrides
            .observed_outcome
            .unwrap_or_else(|| build_observed_settlement_outcome_record(Default::default())),
    }
}

/// Optional field overrides for [`build_post_custody_member_error_params`].
#[derive(Default)]
pub struct PostCustodyMemberErrorParamsOverrides {
    /// Optional replacement [`IdempotencyStorePostCustodyDisposition`].
    pub disposition: Option<IdempotencyStorePostCustodyDisposition>,
    /// Optional replacement [`IdempotencyStoreOperationKind`].
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional explicit `Option<IdempotencyStoreIdentifier>`.
    pub member_identifier: Option<Option<IdempotencyStoreIdentifier>>,
    /// Optional replacement [`BoxedMemberError`].
    pub source: Option<BoxedMemberError>,
}

/// Builds a valid move-only [`PostCustodyMemberErrorParams`].
#[must_use]
pub fn build_post_custody_member_error_params(
    overrides: PostCustodyMemberErrorParamsOverrides,
) -> PostCustodyMemberErrorParams {
    let source = overrides.source.unwrap_or_else(|| {
        let boxed: BoxedMemberError =
            Box::new(build_sample_idempotency_member_error(Default::default()));
        boxed
    });
    PostCustodyMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdempotencyStorePostCustodyDisposition::AmbiguousInFlight),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(IdempotencyStoreOperationKind::SettleStageOutcome),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(IdempotencyStoreIdentifier::Redb)),
        source,
    }
}

/// Optional field overrides for [`build_post_custody_emitted_output_refusal_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PostCustodyEmittedOutputRefusalParamsOverrides {
    /// Optional replacement [`IdempotencyStorePostCustodyDisposition`].
    pub disposition: Option<IdempotencyStorePostCustodyDisposition>,
    /// Optional replacement [`IdempotencyStoreOperationKind`].
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional explicit `Option<IdempotencyStoreIdentifier>`.
    pub member_identifier: Option<Option<IdempotencyStoreIdentifier>>,
    /// Optional explicit `Option<IdempotencyStoreDeclarationError>`.
    pub declaration_error: Option<Option<IdempotencyStoreDeclarationError>>,
}

/// Builds a valid [`PostCustodyEmittedOutputRefusalParams`].
#[must_use]
pub fn build_post_custody_emitted_output_refusal_params(
    overrides: PostCustodyEmittedOutputRefusalParamsOverrides,
) -> PostCustodyEmittedOutputRefusalParams {
    PostCustodyEmittedOutputRefusalParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdempotencyStorePostCustodyDisposition::SettledPostEffect),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(IdempotencyStoreOperationKind::SettleStageOutcome),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(IdempotencyStoreIdentifier::Redb)),
        declaration_error: overrides.declaration_error.unwrap_or(None),
    }
}

/// Builds a valid move-only [`IdempotencyStoreError`].
#[must_use]
pub fn build_idempotency_store_error(
    overrides: IdempotencyStoreErrorOverrides,
) -> IdempotencyStoreError {
    let params = build_idempotency_store_error_constructor_params(overrides);
    let permits_recovery = match params.disposition {
        IdempotencyStoreDisposition::ValueRefusal
        | IdempotencyStoreDisposition::PreEffectFailure => true,
        IdempotencyStoreDisposition::SettledPostEffectFailure
        | IdempotencyStoreDisposition::AmbiguousInFlightFailure => false,
    };
    let (cause, operation_kind, is_replay) = match params.cause {
        IdempotencyStoreCause::MemberSource(source) => (
            IdempotencyStoreCause::MemberSource(source),
            params.operation_kind,
            false,
        ),
        IdempotencyStoreCause::RefusalDetail(detail) => match detail {
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(ctx) => {
                if permits_recovery
                    || ctx.rejected_slot == IdempotencyStoreSlotKind::EmittedOutputForm
                {
                    let op = ctx.operation_kind;
                    (
                        IdempotencyStoreCause::RefusalDetail(
                            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(ctx),
                        ),
                        op,
                        false,
                    )
                } else {
                    let boxed: BoxedMemberError =
                        Box::new(build_sample_idempotency_member_error(Default::default()));
                    (
                        IdempotencyStoreCause::MemberSource(boxed),
                        params.operation_kind,
                        false,
                    )
                }
            }
            IdempotencyStoreRefusalDetail::ReplayedFailure(observed) => {
                if permits_recovery {
                    (
                        IdempotencyStoreCause::RefusalDetail(
                            IdempotencyStoreRefusalDetail::ReplayedFailure(observed),
                        ),
                        params.operation_kind,
                        true,
                    )
                } else {
                    let boxed: BoxedMemberError =
                        Box::new(build_sample_idempotency_member_error(Default::default()));
                    (
                        IdempotencyStoreCause::MemberSource(boxed),
                        params.operation_kind,
                        false,
                    )
                }
            }
            other_detail @ (IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_)) => {
                if permits_recovery {
                    (
                        IdempotencyStoreCause::RefusalDetail(other_detail),
                        params.operation_kind,
                        false,
                    )
                } else {
                    let boxed: BoxedMemberError =
                        Box::new(build_sample_idempotency_member_error(Default::default()));
                    (
                        IdempotencyStoreCause::MemberSource(boxed),
                        params.operation_kind,
                        false,
                    )
                }
            }
        },
    };
    let unconsumed_single_use_slots = if permits_recovery && !is_replay {
        params.unconsumed_single_use_slots
    } else {
        Vec::new()
    };
    IdempotencyStoreError {
        disposition: params.disposition,
        operation_kind,
        member_identifier: params.member_identifier,
        cause,
        unconsumed_single_use_slots,
    }
}

/// Optional field overrides for [`build_idempotency_store_error_split`].
#[derive(Default)]
pub struct IdempotencyStoreErrorSplitOverrides {
    /// Optional replacement [`IdempotencyStoreError`] (emptied of slots if needed).
    pub error_without_inputs: Option<IdempotencyStoreError>,
    /// Optional replacement [`RecoveredSingleUseInputs`].
    pub recovered_inputs: Option<RecoveredSingleUseInputs>,
}

/// Builds a valid move-only [`IdempotencyStoreErrorSplit`].
#[must_use]
pub fn build_idempotency_store_error_split(
    overrides: IdempotencyStoreErrorSplitOverrides,
) -> IdempotencyStoreErrorSplit {
    let mut error_without_inputs = overrides
        .error_without_inputs
        .unwrap_or_else(|| build_idempotency_store_error(Default::default()));
    error_without_inputs.unconsumed_single_use_slots.clear();
    let recovered_inputs = overrides
        .recovered_inputs
        .unwrap_or_else(|| build_recovered_single_use_inputs(Default::default()));
    IdempotencyStoreErrorSplit {
        error_without_inputs,
        recovered_inputs,
    }
}
