//! Reusable `test-support` builders for [`super`] error constructor parameters, [`super::RedbIdempotencyStoreError`], rejection errors, recovery splits, and instrumentation views.

#![allow(clippy::expect_used)]

use at_rest_cipher_port::error::AtRestCipherDisposition;
use clock_port::error::ClockDisposition;
use filesystem_port::error::FilesystemDisposition;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    SingleUseCustodySlot, build_single_use_custody_slot,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, RecoveredSingleUseSlotSummary,
};

use crate::declaration::RedbInnerFamilyKind;

use super::interface::{
    PostCustodyRedbErrorParams, PreCustodyRedbErrorParams, RedbErrorBuildReason,
    RedbErrorCauseKind, RedbErrorInstrumentationView, RedbIdempotencyStoreCause,
    RedbIdempotencyStoreError, RedbIdempotencyStoreErrorConstructorParams,
    RedbIdempotencyStoreErrorRejectedError, RedbIdempotencyStoreErrorRejectedParams,
    RedbIdempotencyStoreErrorSplit, RedbOperationErrorContext, RedbStorageFailureDetail,
    RedbStorageFailureDetailParams, RedbStorageFailureKind, RedbTypedFailureCause,
};
use super::mock::{build_redb_operation_error_context, build_redb_typed_failure_cause};

/// Optional field overrides for [`build_pre_custody_redb_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PreCustodyRedbErrorParamsOverrides {
    /// Optional replacement [`IdempotencyStorePreCustodyDisposition`].
    pub disposition: Option<IdempotencyStorePreCustodyDisposition>,
    /// Optional replacement [`RedbOperationErrorContext`].
    pub operation_context: Option<RedbOperationErrorContext>,
    /// Optional replacement [`RedbTypedFailureCause`].
    pub cause: Option<RedbTypedFailureCause>,
    /// Optional replacement unconsumed move-only single-use custody slots.
    pub unconsumed_single_use_slots: Option<Vec<SingleUseCustodySlot>>,
}

/// Builds valid [`PreCustodyRedbErrorParams`] defaulting to `PreEffectFailure` with one custody slot.
#[must_use]
pub fn build_pre_custody_redb_error_params(
    overrides: PreCustodyRedbErrorParamsOverrides,
) -> PreCustodyRedbErrorParams {
    PreCustodyRedbErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
        operation_context: overrides
            .operation_context
            .unwrap_or_else(|| build_redb_operation_error_context(Default::default())),
        cause: overrides
            .cause
            .unwrap_or_else(|| build_redb_typed_failure_cause(Default::default())),
        unconsumed_single_use_slots: overrides
            .unconsumed_single_use_slots
            .unwrap_or_else(|| vec![build_single_use_custody_slot(Default::default())]),
    }
}

/// Optional field overrides for [`build_post_custody_redb_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PostCustodyRedbErrorParamsOverrides {
    /// Optional replacement [`IdempotencyStorePostCustodyDisposition`].
    pub disposition: Option<IdempotencyStorePostCustodyDisposition>,
    /// Optional replacement [`RedbOperationErrorContext`].
    pub operation_context: Option<RedbOperationErrorContext>,
    /// Optional replacement [`RedbTypedFailureCause`].
    pub cause: Option<RedbTypedFailureCause>,
}

/// Builds valid [`PostCustodyRedbErrorParams`] defaulting to `AmbiguousInFlight`.
#[must_use]
pub fn build_post_custody_redb_error_params(
    overrides: PostCustodyRedbErrorParamsOverrides,
) -> PostCustodyRedbErrorParams {
    PostCustodyRedbErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdempotencyStorePostCustodyDisposition::AmbiguousInFlight),
        operation_context: overrides
            .operation_context
            .unwrap_or_else(|| build_redb_operation_error_context(Default::default())),
        cause: overrides
            .cause
            .unwrap_or_else(|| build_redb_typed_failure_cause(Default::default())),
    }
}

/// Optional field overrides for [`build_redb_idempotency_store_error_constructor_params`] and [`build_redb_idempotency_store_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RedbIdempotencyStoreErrorConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyStoreDisposition`].
    pub disposition: Option<IdempotencyStoreDisposition>,
    /// Optional replacement [`RedbOperationErrorContext`].
    pub operation_context: Option<RedbOperationErrorContext>,
    /// Optional replacement [`RedbIdempotencyStoreCause`].
    pub cause: Option<RedbIdempotencyStoreCause>,
    /// Optional replacement unconsumed single-use custody slots.
    pub unconsumed_single_use_slots: Option<Vec<SingleUseCustodySlot>>,
}

/// Alias for [`RedbIdempotencyStoreErrorConstructorParamsOverrides`].
pub type RedbIdempotencyStoreErrorOverrides = RedbIdempotencyStoreErrorConstructorParamsOverrides;

/// Builds [`RedbIdempotencyStoreErrorConstructorParams`], aligning unspecified `cause` table and slot list to `operation_context` and `disposition`.
#[must_use]
pub fn build_redb_idempotency_store_error_constructor_params(
    overrides: RedbIdempotencyStoreErrorConstructorParamsOverrides,
) -> RedbIdempotencyStoreErrorConstructorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(IdempotencyStoreDisposition::PreEffectFailure);
    let operation_context = overrides
        .operation_context
        .unwrap_or_else(|| build_redb_operation_error_context(Default::default()));
    let cause = overrides.cause.unwrap_or_else(|| {
        RedbIdempotencyStoreCause::Storage(RedbStorageFailureDetail::new(
            RedbStorageFailureDetailParams {
                failure_kind: RedbStorageFailureKind::KeyValueStorage,
                table_kind: operation_context.table_kind(),
            },
        ))
    });
    let unconsumed_single_use_slots = overrides.unconsumed_single_use_slots.unwrap_or_else(|| {
        if disposition.permits_single_use_recovery() {
            vec![build_single_use_custody_slot(Default::default())]
        } else {
            Vec::new()
        }
    });
    RedbIdempotencyStoreErrorConstructorParams {
        disposition,
        operation_context,
        cause,
        unconsumed_single_use_slots,
    }
}

/// Builds a valid [`RedbIdempotencyStoreError`] via [`RedbIdempotencyStoreError::try_new`].
#[must_use]
pub fn build_redb_idempotency_store_error(
    overrides: RedbIdempotencyStoreErrorOverrides,
) -> RedbIdempotencyStoreError {
    RedbIdempotencyStoreError::try_new(build_redb_idempotency_store_error_constructor_params(
        overrides,
    ))
    .expect("built RedbIdempotencyStoreErrorConstructorParams satisfy error invariants")
}

/// Optional field overrides for [`build_redb_idempotency_store_error_rejected_params`] and [`build_redb_idempotency_store_error_rejected_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RedbIdempotencyStoreErrorRejectedParamsOverrides {
    /// Optional replacement [`RedbErrorBuildReason`].
    pub reason: Option<RedbErrorBuildReason>,
    /// Optional replacement unconsumed move-only single-use custody slots.
    pub unconsumed_single_use_slots: Option<Vec<SingleUseCustodySlot>>,
}

/// Alias for [`RedbIdempotencyStoreErrorRejectedParamsOverrides`].
pub type RedbIdempotencyStoreErrorRejectedErrorOverrides =
    RedbIdempotencyStoreErrorRejectedParamsOverrides;

/// Builds valid [`RedbIdempotencyStoreErrorRejectedParams`] defaulting to `SingleUseRecoveryForbiddenForDisposition` with one custody slot.
#[must_use]
pub fn build_redb_idempotency_store_error_rejected_params(
    overrides: RedbIdempotencyStoreErrorRejectedParamsOverrides,
) -> RedbIdempotencyStoreErrorRejectedParams {
    let unconsumed_single_use_slots = overrides
        .unconsumed_single_use_slots
        .unwrap_or_else(|| vec![build_single_use_custody_slot(Default::default())]);
    let reason = overrides.reason.unwrap_or(
        RedbErrorBuildReason::SingleUseRecoveryForbiddenForDisposition {
            disposition: IdempotencyStoreDisposition::SettledPostEffectFailure,
            slot_count: unconsumed_single_use_slots.len(),
        },
    );
    RedbIdempotencyStoreErrorRejectedParams {
        reason,
        unconsumed_single_use_slots,
    }
}

/// Builds a valid [`RedbIdempotencyStoreErrorRejectedError`] via [`RedbIdempotencyStoreErrorRejectedError::from_parts`].
#[must_use]
pub fn build_redb_idempotency_store_error_rejected_error(
    overrides: RedbIdempotencyStoreErrorRejectedErrorOverrides,
) -> RedbIdempotencyStoreErrorRejectedError {
    RedbIdempotencyStoreErrorRejectedError::from_parts(
        build_redb_idempotency_store_error_rejected_params(overrides),
    )
}

/// Optional field overrides for [`build_redb_idempotency_store_error_split`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RedbIdempotencyStoreErrorSplitOverrides {
    /// Optional replacement stripped [`RedbIdempotencyStoreError`] (normalized to carry zero unconsumed slots).
    pub error_without_inputs: Option<RedbIdempotencyStoreError>,
    /// Optional replacement extracted `recovered_slots`.
    pub recovered_slots: Option<Vec<SingleUseCustodySlot>>,
}

/// Builds a valid [`RedbIdempotencyStoreErrorSplit`] defaulting to one recovered custody slot.
#[must_use]
pub fn build_redb_idempotency_store_error_split(
    overrides: RedbIdempotencyStoreErrorSplitOverrides,
) -> RedbIdempotencyStoreErrorSplit {
    let split = overrides
        .error_without_inputs
        .unwrap_or_else(|| build_redb_idempotency_store_error(Default::default()))
        .split_unconsumed_single_use_inputs();
    RedbIdempotencyStoreErrorSplit {
        error_without_inputs: split.error_without_inputs,
        recovered_slots: overrides.recovered_slots.unwrap_or(split.recovered_slots),
    }
}

/// Optional field overrides for [`build_redb_error_instrumentation_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbErrorInstrumentationViewOverrides {
    /// Optional replacement `member_identifier`.
    pub member_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement `disposition`.
    pub disposition: Option<IdempotencyStoreDisposition>,
    /// Optional replacement `operation_kind`.
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional replacement `table_kind`.
    pub table_kind: Option<Option<IdempotencyRecordTableKind>>,
    /// Optional replacement `cause_kind`.
    pub cause_kind: Option<RedbErrorCauseKind>,
    /// Optional replacement `inner_family_kind`.
    pub inner_family_kind: Option<Option<RedbInnerFamilyKind>>,
    /// Optional replacement `storage_failure_kind`.
    pub storage_failure_kind: Option<Option<RedbStorageFailureKind>>,
    /// Optional replacement `inner_clock_disposition`.
    pub inner_clock_disposition: Option<Option<ClockDisposition>>,
    /// Optional replacement `inner_filesystem_disposition`.
    pub inner_filesystem_disposition: Option<Option<FilesystemDisposition>>,
    /// Optional replacement `inner_at_rest_disposition`.
    pub inner_at_rest_disposition: Option<Option<AtRestCipherDisposition>>,
    /// Optional replacement `unconsumed_slots`.
    pub unconsumed_slots: Option<Vec<RecoveredSingleUseSlotSummary>>,
}

/// Builds a valid secret-free [`RedbErrorInstrumentationView`] aligned with [`build_redb_idempotency_store_error`].
#[must_use]
pub fn build_redb_error_instrumentation_view(
    overrides: RedbErrorInstrumentationViewOverrides,
) -> RedbErrorInstrumentationView {
    let default_view =
        build_redb_idempotency_store_error(Default::default()).instrumentation_view();
    RedbErrorInstrumentationView {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(default_view.member_identifier),
        disposition: overrides.disposition.unwrap_or(default_view.disposition),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(default_view.operation_kind),
        table_kind: overrides.table_kind.unwrap_or(default_view.table_kind),
        cause_kind: overrides.cause_kind.unwrap_or(default_view.cause_kind),
        inner_family_kind: overrides
            .inner_family_kind
            .unwrap_or(default_view.inner_family_kind),
        storage_failure_kind: overrides
            .storage_failure_kind
            .unwrap_or(default_view.storage_failure_kind),
        inner_clock_disposition: overrides
            .inner_clock_disposition
            .unwrap_or(default_view.inner_clock_disposition),
        inner_filesystem_disposition: overrides
            .inner_filesystem_disposition
            .unwrap_or(default_view.inner_filesystem_disposition),
        inner_at_rest_disposition: overrides
            .inner_at_rest_disposition
            .unwrap_or(default_view.inner_at_rest_disposition),
        unconsumed_slots: overrides
            .unconsumed_slots
            .unwrap_or(default_view.unconsumed_slots),
    }
}
