//! `test-support` builders and `Overrides` structs for [`StorageError`], [`StorageErrorConstructorParams`], infallible
//! `StorageError` constructor parameter structs, [`StorageErrorParts`], and [`StorageErrorConstructionError`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_settlement_outcome_envelope,
};

use crate::declaration::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageIdentifier, StorageInputSlot,
};

use super::interface::{
    BoxedStorageMemberError, PostCustodyMemberStorageErrorParams,
    PreCustodyMemberStorageErrorParams, PreCustodyRefusalStorageErrorParams, StorageDisposition,
    StorageError, StorageErrorCause, StorageErrorConstructionError, StorageErrorConstructionReason,
    StorageErrorConstructorParams, StorageErrorParts, StorageFailureContext,
    StoragePostCustodyDisposition, StoragePreCustodyDisposition, StorageRecoverableRefusalDetail,
    StorageSingleUseInput, StorageUnconsumedInputs, StorageZeroRecoveryRefusalDetail,
    ZeroRecoveryRefusalStorageErrorParams,
};
use super::mock::{
    StorageFailureContextOverrides, StorageUnconsumedInputsOverrides,
    SyntheticStorageMemberErrorOverrides, build_boxed_storage_member_error,
    build_checkpoint_ticket_single_use_input, build_storage_failure_context,
    build_storage_unconsumed_inputs,
};

/// Optional field overrides for [`build_storage_error_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageErrorConstructorParamsOverrides {
    /// Optional replacement [`StorageDisposition`].
    pub disposition: Option<StorageDisposition>,
    /// Optional replacement [`StorageErrorCause`].
    pub cause: Option<StorageErrorCause>,
    /// Optional replacement [`StorageFailureContext`].
    pub context: Option<Option<StorageFailureContext>>,
    /// Optional replacement `unconsumed_single_use_inputs`.
    pub unconsumed_single_use_inputs: Option<Vec<StorageSingleUseInput>>,
}

/// Builds a valid [`StorageErrorConstructorParams`] with documented pre-effect defaults.
#[must_use]
pub fn build_storage_error_constructor_params(
    overrides: StorageErrorConstructorParamsOverrides,
) -> StorageErrorConstructorParams {
    StorageErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(StorageDisposition::PreEffectFailure),
        cause: overrides
            .cause
            .unwrap_or_else(|| StorageErrorCause::MemberSource {
                member_id: StorageIdentifier::Redb,
                source: build_boxed_storage_member_error(
                    SyntheticStorageMemberErrorOverrides::default(),
                ),
            }),
        context: overrides.context.unwrap_or_else(|| {
            Some(build_storage_failure_context(
                StorageFailureContextOverrides::default(),
            ))
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_pre_custody_member_storage_error_params`].
#[derive(Debug, Default)]
pub struct PreCustodyMemberStorageErrorParamsOverrides {
    /// Optional replacement [`StoragePreCustodyDisposition`].
    pub disposition: Option<StoragePreCustodyDisposition>,
    /// Optional replacement [`StorageIdentifier`].
    pub member_id: Option<StorageIdentifier>,
    /// Optional replacement [`BoxedStorageMemberError`].
    pub source: Option<BoxedStorageMemberError>,
    /// Optional replacement [`StorageFailureContext`].
    pub context: Option<Option<StorageFailureContext>>,
    /// Optional replacement [`StorageUnconsumedInputs`].
    pub unconsumed_single_use_inputs: Option<StorageUnconsumedInputs>,
}

/// Builds a valid [`PreCustodyMemberStorageErrorParams`] for [`StorageError::from_pre_custody_member`].
#[must_use]
pub fn build_pre_custody_member_storage_error_params(
    overrides: PreCustodyMemberStorageErrorParamsOverrides,
) -> PreCustodyMemberStorageErrorParams {
    PreCustodyMemberStorageErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(StoragePreCustodyDisposition::PreEffectFailure),
        member_id: overrides.member_id.unwrap_or(StorageIdentifier::Redb),
        source: overrides.source.unwrap_or_else(|| {
            build_boxed_storage_member_error(SyntheticStorageMemberErrorOverrides::default())
        }),
        context: overrides.context.unwrap_or_else(|| {
            Some(build_storage_failure_context(
                StorageFailureContextOverrides::default(),
            ))
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_else(|| {
            build_storage_unconsumed_inputs(StorageUnconsumedInputsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_pre_custody_refusal_storage_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PreCustodyRefusalStorageErrorParamsOverrides {
    /// Optional replacement [`StoragePreCustodyDisposition`].
    pub disposition: Option<StoragePreCustodyDisposition>,
    /// Optional replacement [`StorageRecoverableRefusalDetail`].
    pub detail: Option<StorageRecoverableRefusalDetail>,
    /// Optional replacement [`StorageFailureContext`].
    pub context: Option<Option<StorageFailureContext>>,
    /// Optional replacement [`StorageUnconsumedInputs`].
    pub unconsumed_single_use_inputs: Option<StorageUnconsumedInputs>,
}

/// Builds a valid [`PreCustodyRefusalStorageErrorParams`] for [`StorageError::from_pre_custody_refusal`].
#[must_use]
pub fn build_pre_custody_refusal_storage_error_params(
    overrides: PreCustodyRefusalStorageErrorParamsOverrides,
) -> PreCustodyRefusalStorageErrorParams {
    PreCustodyRefusalStorageErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(StoragePreCustodyDisposition::ValueRefusal),
        detail: overrides
            .detail
            .unwrap_or(StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: StorageInputSlot::TransactionRequestSlot,
            }),
        context: overrides.context.unwrap_or_else(|| {
            Some(build_storage_failure_context(
                StorageFailureContextOverrides::default(),
            ))
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_else(|| {
            build_storage_unconsumed_inputs(StorageUnconsumedInputsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_zero_recovery_refusal_storage_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZeroRecoveryRefusalStorageErrorParamsOverrides {
    /// Optional replacement [`StorageDisposition`].
    pub disposition: Option<StorageDisposition>,
    /// Optional replacement [`StorageZeroRecoveryRefusalDetail`].
    pub detail: Option<StorageZeroRecoveryRefusalDetail>,
    /// Optional replacement [`StorageFailureContext`].
    pub context: Option<Option<StorageFailureContext>>,
}

/// Builds a valid [`ZeroRecoveryRefusalStorageErrorParams`] for [`StorageError::from_zero_recovery_refusal`].
#[must_use]
pub fn build_zero_recovery_refusal_storage_error_params(
    overrides: ZeroRecoveryRefusalStorageErrorParamsOverrides,
) -> ZeroRecoveryRefusalStorageErrorParams {
    ZeroRecoveryRefusalStorageErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(StorageDisposition::ValueRefusal),
        detail: overrides.detail.unwrap_or_else(|| {
            StorageZeroRecoveryRefusalDetail::ReplayedFailure {
                outcome: build_settlement_outcome_envelope(
                    SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
                ),
            }
        }),
        context: overrides.context.unwrap_or_else(|| {
            Some(build_storage_failure_context(
                StorageFailureContextOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_post_custody_member_storage_error_params`].
#[derive(Debug, Default)]
pub struct PostCustodyMemberStorageErrorParamsOverrides {
    /// Optional replacement [`StoragePostCustodyDisposition`].
    pub disposition: Option<StoragePostCustodyDisposition>,
    /// Optional replacement [`StorageIdentifier`].
    pub member_id: Option<StorageIdentifier>,
    /// Optional replacement [`BoxedStorageMemberError`].
    pub source: Option<BoxedStorageMemberError>,
    /// Optional replacement [`StorageFailureContext`].
    pub context: Option<Option<StorageFailureContext>>,
}

/// Builds a valid [`PostCustodyMemberStorageErrorParams`] for [`StorageError::from_post_custody_member`].
#[must_use]
pub fn build_post_custody_member_storage_error_params(
    overrides: PostCustodyMemberStorageErrorParamsOverrides,
) -> PostCustodyMemberStorageErrorParams {
    PostCustodyMemberStorageErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(StoragePostCustodyDisposition::AmbiguousInFlightFailure),
        member_id: overrides.member_id.unwrap_or(StorageIdentifier::Redb),
        source: overrides.source.unwrap_or_else(|| {
            build_boxed_storage_member_error(SyntheticStorageMemberErrorOverrides::default())
        }),
        context: overrides.context.unwrap_or_else(|| {
            Some(build_storage_failure_context(
                StorageFailureContextOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_storage_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageErrorOverrides {
    /// Optional replacement [`StorageDisposition`].
    pub disposition: Option<StorageDisposition>,
    /// Optional replacement [`StorageErrorCause`].
    pub cause: Option<StorageErrorCause>,
    /// Optional replacement [`StorageFailureContext`].
    pub context: Option<Option<StorageFailureContext>>,
    /// Optional replacement `unconsumed_single_use_inputs`.
    pub unconsumed_single_use_inputs: Option<Vec<StorageSingleUseInput>>,
}

/// Builds a valid [`StorageError`] via [`StorageError::try_new`].
#[must_use]
pub fn build_storage_error(overrides: StorageErrorOverrides) -> StorageError {
    StorageError::try_new(build_storage_error_constructor_params(
        StorageErrorConstructorParamsOverrides {
            disposition: overrides.disposition,
            cause: overrides.cause,
            context: overrides.context,
            unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs,
        },
    ))
    .expect("built StorageErrorConstructorParams satisfy StorageError recovery and attribution invariants")
}

/// Optional field overrides for [`build_storage_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageErrorPartsOverrides {
    /// Optional replacement [`StorageDisposition`].
    pub disposition: Option<StorageDisposition>,
    /// Optional replacement [`StorageErrorCause`].
    pub cause: Option<StorageErrorCause>,
    /// Optional replacement [`StorageFailureContext`].
    pub context: Option<Option<StorageFailureContext>>,
    /// Optional replacement `unconsumed_single_use_inputs`.
    pub unconsumed_single_use_inputs: Option<Vec<StorageSingleUseInput>>,
}

/// Builds a valid [`StorageErrorParts`] matching [`build_storage_error`] defaults.
#[must_use]
pub fn build_storage_error_parts(overrides: StorageErrorPartsOverrides) -> StorageErrorParts {
    build_storage_error(StorageErrorOverrides {
        disposition: overrides.disposition,
        cause: overrides.cause,
        context: overrides.context,
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs,
    })
    .into_parts()
}

/// Optional field overrides for [`build_storage_error_construction_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageErrorConstructionErrorOverrides {
    /// Optional replacement [`StorageErrorConstructionReason`].
    pub reason: Option<StorageErrorConstructionReason>,
    /// Optional replacement preserved `unconsumed_single_use_inputs`.
    pub unconsumed_single_use_inputs: Option<Vec<StorageSingleUseInput>>,
}

/// Builds a valid move-only [`StorageErrorConstructionError`] preserving single-use inputs for recovery assertions.
#[must_use]
pub fn build_storage_error_construction_error(
    overrides: StorageErrorConstructionErrorOverrides,
) -> StorageErrorConstructionError {
    let unconsumed_single_use_inputs =
        overrides.unconsumed_single_use_inputs.unwrap_or_else(|| {
            vec![build_checkpoint_ticket_single_use_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            )]
        });
    let default_count = unconsumed_single_use_inputs.len();
    let reason = overrides.reason.unwrap_or(
        StorageErrorConstructionReason::UnconsumedInputsDisallowedForDisposition {
            disposition: StorageDisposition::SettledPostEffectFailure,
            input_count: default_count,
        },
    );
    StorageErrorConstructionError {
        reason,
        unconsumed_single_use_inputs,
    }
}
