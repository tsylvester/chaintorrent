//! Reusable `test-support` `*Overrides` and `build_*` builders for [`super::SeedHostMoveRecoveryParams`], [`super::SeedHostErrorConstructorParams`], [`super::SeedHostErrorParts`], and [`super::SeedHostErrorConstructionError`].

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};

use crate::declaration::{
    SeedHostIdentifier, SeedHostInputSlot, SeedHostMoveRecoveryError,
    SeedHostMoveRecoveryErrorOverrides, SeedHostOperationKind, SeedHostOutputSlot,
    SeedHostSingleUseTicket, SeedHostSingleUseTicketOverrides, build_seed_host_move_recovery_error,
    build_seed_host_single_use_ticket,
};

use super::interface::{
    SeedHostDisposition, SeedHostErrorCause, SeedHostErrorConstructionError,
    SeedHostErrorConstructionErrorInner, SeedHostErrorConstructionErrorParts,
    SeedHostErrorConstructorParams, SeedHostErrorParams, SeedHostErrorParts,
    SeedHostInfallibleCause, SeedHostKeyPayloadMismatch, SeedHostMoveRecoveryParams,
    SeedHostRecoverableValueRefusal, SeedHostRefusalDetail, SeedHostSlotBoundary,
    SeedHostValidationError,
};
use super::mock::{SeedHostErrorOverrides, build_seed_host_error};

fn default_disposition_for_cause(cause: &SeedHostErrorCause) -> SeedHostDisposition {
    for candidate in SeedHostDisposition::ALL {
        if cause.admits_disposition(candidate) {
            return candidate;
        }
    }
    SeedHostDisposition::ValueRefusal
}

fn default_member_id_for_cause(cause: &SeedHostErrorCause) -> Option<SeedHostIdentifier> {
    match cause {
        SeedHostErrorCause::MemberSource(_) => Some(SeedHostIdentifier::Owned),
        SeedHostErrorCause::RefusalDetail(detail) => match &**detail {
            SeedHostRefusalDetail::UnselectedIdentifier { .. } => None,
            SeedHostRefusalDetail::ReceiptFormRefusal { .. }
            | SeedHostRefusalDetail::BoundaryValidation { .. }
            | SeedHostRefusalDetail::AuthorityScopeDenied { .. }
            | SeedHostRefusalDetail::ReplayedFailure { .. }
            | SeedHostRefusalDetail::LiveLeaseConflict { .. }
            | SeedHostRefusalDetail::SupersededLeaseToken { .. }
            | SeedHostRefusalDetail::ResumeCustodyNotFound { .. }
            | SeedHostRefusalDetail::KeyPayloadMismatch { .. }
            | SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput { .. }
            | SeedHostRefusalDetail::CapacityQuotaExceeded { .. }
            | SeedHostRefusalDetail::HoldingStateConflict(_)
            | SeedHostRefusalDetail::CustodyChallengeFailed(_) => Some(SeedHostIdentifier::Owned),
        },
    }
}

/// Optional field overrides for [`build_seed_host_move_recovery_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostMoveRecoveryParamsOverrides {
    /// Optional replacement `Option<SeedHostIdentifier>`.
    pub member_id: Option<Option<SeedHostIdentifier>>,
    /// Optional replacement `Option<SeedHostOperationKind>`.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement `Option<SeedHostSlotBoundary>`.
    pub slot: Option<Option<SeedHostSlotBoundary>>,
    /// Optional replacement [`SeedHostMoveRecoveryError`].
    pub error: Option<SeedHostMoveRecoveryError>,
}

/// Builds valid [`SeedHostMoveRecoveryParams`] preserving an unconsumed single-use stage ticket by default.
#[must_use]
pub fn build_seed_host_move_recovery_params(
    overrides: SeedHostMoveRecoveryParamsOverrides,
) -> SeedHostMoveRecoveryParams {
    SeedHostMoveRecoveryParams {
        member_id: overrides
            .member_id
            .unwrap_or(Some(SeedHostIdentifier::Owned)),
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        slot: overrides.slot.unwrap_or(Some(SeedHostSlotBoundary::Input(
            SeedHostInputSlot::Outboard,
        ))),
        error: overrides.error.unwrap_or_else(|| {
            build_seed_host_move_recovery_error(SeedHostMoveRecoveryErrorOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_seed_host_error_constructor_params`].
#[derive(Debug, Default)]
pub struct SeedHostErrorConstructorParamsOverrides {
    /// Optional replacement [`SeedHostDisposition`].
    pub disposition: Option<SeedHostDisposition>,
    /// Optional replacement `Option<SeedHostIdentifier>`.
    pub member_id: Option<Option<SeedHostIdentifier>>,
    /// Optional replacement `Option<SeedHostOperationKind>`.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`SeedHostErrorCause`].
    pub cause: Option<SeedHostErrorCause>,
    /// Optional replacement `Option<SeedHostSingleUseTicket>`.
    pub unconsumed_single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds valid [`SeedHostErrorConstructorParams`] keeping `disposition` and `member_id` compatible with `cause` by default.
#[must_use]
pub fn build_seed_host_error_constructor_params(
    overrides: SeedHostErrorConstructorParamsOverrides,
) -> SeedHostErrorConstructorParams {
    let default_slot = match overrides.disposition {
        None | Some(SeedHostDisposition::ValueRefusal) => {
            SeedHostSlotBoundary::Input(SeedHostInputSlot::TargetRoot)
        }
        Some(
            SeedHostDisposition::PreEffectFailure
            | SeedHostDisposition::SettledPostEffectFailure
            | SeedHostDisposition::AmbiguousInFlightFailure,
        ) => SeedHostSlotBoundary::Output(SeedHostOutputSlot::Root),
    };
    let cause = overrides.cause.unwrap_or_else(|| {
        SeedHostErrorCause::from_refusal_detail(SeedHostRefusalDetail::ReceiptFormRefusal {
            slot: default_slot,
        })
    });
    let disposition = overrides
        .disposition
        .unwrap_or_else(|| default_disposition_for_cause(&cause));
    let member_id = overrides
        .member_id
        .unwrap_or_else(|| default_member_id_for_cause(&cause));
    SeedHostErrorConstructorParams {
        disposition,
        member_id,
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        cause,
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_seed_host_error_parts`].
#[derive(Debug, Default)]
pub struct SeedHostErrorPartsOverrides {
    /// Optional replacement [`SeedHostDisposition`].
    pub disposition: Option<SeedHostDisposition>,
    /// Optional replacement `Option<SeedHostIdentifier>`.
    pub member_id: Option<Option<SeedHostIdentifier>>,
    /// Optional replacement `Option<SeedHostOperationKind>`.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`SeedHostErrorCause`].
    pub cause: Option<SeedHostErrorCause>,
    /// Optional replacement `Option<SeedHostSingleUseTicket>`.
    pub unconsumed_single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds valid [`SeedHostErrorParts`] matching [`build_seed_host_error`] defaults.
#[must_use]
pub fn build_seed_host_error_parts(overrides: SeedHostErrorPartsOverrides) -> SeedHostErrorParts {
    build_seed_host_error(SeedHostErrorOverrides {
        disposition: overrides.disposition,
        member_id: overrides.member_id,
        operation: overrides.operation,
        cause: overrides.cause,
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket,
    })
    .into_parts()
}

/// Optional field overrides for [`build_seed_host_error_construction_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostErrorConstructionErrorPartsOverrides {
    /// Optional replacement [`SeedHostValidationError`].
    pub reason: Option<SeedHostValidationError>,
    /// Optional replacement `Option<SeedHostSingleUseTicket>`.
    pub unconsumed_single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds valid [`SeedHostErrorConstructionErrorParts`] preserving an unconsumed single-use stage ticket by default.
#[must_use]
pub fn build_seed_host_error_construction_error_parts(
    overrides: SeedHostErrorConstructionErrorPartsOverrides,
) -> SeedHostErrorConstructionErrorParts {
    SeedHostErrorConstructionErrorParts {
        reason: overrides.reason.unwrap_or(
            SeedHostValidationError::SingleUseRecoveryForbiddenForDisposition {
                disposition: SeedHostDisposition::SettledPostEffectFailure,
            },
        ),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or_else(|| {
            Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_seed_host_error_construction_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostErrorConstructionErrorOverrides {
    /// Optional replacement [`SeedHostValidationError`].
    pub reason: Option<SeedHostValidationError>,
    /// Optional replacement `Option<SeedHostSingleUseTicket>`.
    pub unconsumed_single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds a valid move-only [`SeedHostErrorConstructionError`].
#[must_use]
pub fn build_seed_host_error_construction_error(
    overrides: SeedHostErrorConstructionErrorOverrides,
) -> SeedHostErrorConstructionError {
    let parts = build_seed_host_error_construction_error_parts(
        SeedHostErrorConstructionErrorPartsOverrides {
            reason: overrides.reason,
            unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket,
        },
    );
    SeedHostErrorConstructionError {
        inner: Box::new(SeedHostErrorConstructionErrorInner {
            reason: parts.reason,
            unconsumed_single_use_ticket: parts.unconsumed_single_use_ticket,
        }),
    }
}

/// Optional field overrides for [`build_seed_host_key_payload_mismatch`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostKeyPayloadMismatchOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement recorded [`InputFingerprint`].
    pub recorded_fingerprint: Option<InputFingerprint>,
    /// Optional replacement presented [`InputFingerprint`].
    pub presented_fingerprint: Option<InputFingerprint>,
}

/// Builds a valid [`SeedHostKeyPayloadMismatch`] with distinct default recorded and presented fingerprints.
#[must_use]
pub fn build_seed_host_key_payload_mismatch(
    overrides: SeedHostKeyPayloadMismatchOverrides,
) -> SeedHostKeyPayloadMismatch {
    SeedHostKeyPayloadMismatch {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        recorded_fingerprint: overrides.recorded_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
        presented_fingerprint: overrides.presented_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
                digest: Some(build_keyed_digest(KeyedDigestOverrides {
                    bytes: Some([0x7A_u8; KEYED_DIGEST_BYTE_LENGTH]),
                })),
            })
        }),
    }
}

/// Optional field overrides for [`build_seed_host_error_params`].
#[derive(Debug, Default)]
pub struct SeedHostErrorParamsOverrides {
    /// Optional replacement `Option<SeedHostOperationKind>`.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`SeedHostInfallibleCause`].
    pub cause: Option<SeedHostInfallibleCause>,
}

/// Builds valid [`SeedHostErrorParams`] for [`super::SeedHostError::new`].
#[must_use]
pub fn build_seed_host_error_params(
    overrides: SeedHostErrorParamsOverrides,
) -> SeedHostErrorParams {
    SeedHostErrorParams {
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        cause: overrides
            .cause
            .unwrap_or(SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(SeedHostIdentifier::Owned),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::TargetRoot,
                },
                unconsumed_single_use_ticket: None,
            }),
    }
}
