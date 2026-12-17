//! Reusable `test-support` synthetic member error and owned-object builders for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_observed_settlement_outcome, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{KdfDomainProfile, KdfIdentifier, KdfInputSlot, KdfOperationMode};

use super::interface::{
    KdfDisposition, KdfError, KdfErrorCause, KdfErrorConstructorParams, KdfErrorInvariantError,
    KdfErrorParts, KdfErrorTryNewError, KdfErrorTryNewErrorParts, KdfPostCustodyDisposition,
    KdfPostCustodyMemberErrorParams, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
    KdfPreEffectProtocolRefusalKind, KdfPreEffectProtocolRefusalParams, KdfReceiptFormMismatch,
    KdfReceiptFormRefusalErrorParams, KdfRefusalDetail, KdfReplayedFailureErrorParams,
    KdfUnconsumedInputs, KdfUnconsumedKeyInput, KdfUnselectedIdentifierErrorParams,
    OpaqueKdfMemberError,
};

const DEFAULT_SYNTHETIC_DETAIL_CODE: u16 = 1_001_u16;

/// Concrete-isolated synthetic member error for opaque-source downcasting proofs (`CR-05@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticKdfMemberError {
    /// Owning closed KDF member identifier that raised the synthetic failure.
    pub member: KdfIdentifier,
    /// Non-secret numeric detail code distinguishing synthetic member error instances.
    pub detail_code: u16,
}

impl Display for SyntheticKdfMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "synthetic {} member failure (detail_code={})",
            self.member.name(),
            self.detail_code
        )
    }
}

impl Error for SyntheticKdfMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

/// Optional field overrides for [`build_synthetic_kdf_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SyntheticKdfMemberErrorOverrides {
    /// Optional replacement [`KdfIdentifier`] member (defaults to [`KdfIdentifier::Kmac256`]).
    pub member: Option<KdfIdentifier>,
    /// Optional replacement synthetic numeric detail code (defaults to `1_001_u16`).
    pub detail_code: Option<u16>,
}

/// Builds a valid [`SyntheticKdfMemberError`] instance with documented concrete-isolated defaults.
#[must_use]
pub fn build_synthetic_kdf_member_error(
    overrides: SyntheticKdfMemberErrorOverrides,
) -> SyntheticKdfMemberError {
    SyntheticKdfMemberError {
        member: overrides.member.unwrap_or(KdfIdentifier::Kmac256),
        detail_code: overrides
            .detail_code
            .unwrap_or(DEFAULT_SYNTHETIC_DETAIL_CODE),
    }
}

/// Optional field overrides for [`build_kdf_unconsumed_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KdfUnconsumedInputsOverrides {
    /// Optional replacement nullable `PrimaryKey` unconsumed single-use input.
    pub primary_key: Option<Option<KdfUnconsumedKeyInput>>,
    /// Optional replacement nullable `SecondaryKey` unconsumed single-use input.
    pub secondary_key: Option<Option<KdfUnconsumedKeyInput>>,
}

/// Builds a valid [`KdfUnconsumedInputs`] instance defaulting to one secret-backed `PrimaryKey` single-use wrapper.
#[must_use]
pub fn build_kdf_unconsumed_inputs(overrides: KdfUnconsumedInputsOverrides) -> KdfUnconsumedInputs {
    let primary_key = overrides.primary_key.unwrap_or_else(|| {
        Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        ))
    });
    let secondary_key = overrides.secondary_key.unwrap_or(None);
    KdfUnconsumedInputs {
        primary_key,
        secondary_key,
    }
}

fn default_member_for_cause(cause: &KdfErrorCause) -> Option<KdfIdentifier> {
    match cause {
        KdfErrorCause::FamilyRefusal(KdfRefusalDetail::UnselectedIdentifier { .. }) => None,
        KdfErrorCause::OpaqueMemberSource(_)
        | KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::ReceiptFormRefusal { .. }
            | KdfRefusalDetail::ReplayedFailure { .. }
            | KdfRefusalDetail::LiveLeaseConflict
            | KdfRefusalDetail::KeyPayloadMismatch
            | KdfRefusalDetail::AlreadyClaimedSingleUseOutput,
        ) => Some(KdfIdentifier::Kmac256),
    }
}

fn default_unconsumed_for_disposition_and_cause(
    disposition: KdfDisposition,
    cause: &KdfErrorCause,
) -> KdfUnconsumedInputs {
    let is_replayed_failure = match cause {
        KdfErrorCause::FamilyRefusal(KdfRefusalDetail::ReplayedFailure { .. }) => true,
        KdfErrorCause::OpaqueMemberSource(_)
        | KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::ReceiptFormRefusal { .. }
            | KdfRefusalDetail::UnselectedIdentifier { .. }
            | KdfRefusalDetail::LiveLeaseConflict
            | KdfRefusalDetail::KeyPayloadMismatch
            | KdfRefusalDetail::AlreadyClaimedSingleUseOutput,
        ) => false,
    };
    if disposition.admits_unconsumed_single_use_recovery() && !is_replayed_failure {
        build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
    } else {
        KdfUnconsumedInputs::empty()
    }
}

/// Optional field overrides for [`build_kdf_error_constructor_params`] and [`build_kdf_error`].
#[derive(Debug, Default)]
pub struct KdfErrorConstructorParamsOverrides {
    /// Optional replacement [`KdfDisposition`] (defaults to [`KdfDisposition::ValueRefusal`]).
    pub disposition: Option<KdfDisposition>,
    /// Optional replacement nullable [`KdfIdentifier`] member.
    pub member: Option<Option<KdfIdentifier>>,
    /// Optional replacement nullable [`KdfDomainProfile`] context.
    pub domain_profile: Option<Option<KdfDomainProfile>>,
    /// Optional replacement nullable [`StageIdempotencyKey`] context.
    pub stage_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`KdfErrorCause`].
    pub cause: Option<KdfErrorCause>,
    /// Optional replacement [`KdfUnconsumedInputs`].
    pub unconsumed_inputs: Option<KdfUnconsumedInputs>,
}

/// Builds a [`KdfErrorConstructorParams`] instance with documented valid defaults and caller-supplied overrides.
#[must_use]
pub fn build_kdf_error_constructor_params(
    overrides: KdfErrorConstructorParamsOverrides,
) -> KdfErrorConstructorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(KdfDisposition::ValueRefusal);
    let cause = overrides.cause.unwrap_or_else(|| {
        KdfErrorCause::OpaqueMemberSource(Box::new(build_synthetic_kdf_member_error(
            SyntheticKdfMemberErrorOverrides::default(),
        )))
    });
    let member = overrides
        .member
        .unwrap_or_else(|| default_member_for_cause(&cause));
    let domain_profile = overrides
        .domain_profile
        .unwrap_or(Some(KdfDomainProfile::PublisherRoot));
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ))
    });
    let unconsumed_inputs = overrides
        .unconsumed_inputs
        .unwrap_or_else(|| default_unconsumed_for_disposition_and_cause(disposition, &cause));
    KdfErrorConstructorParams {
        disposition,
        member,
        domain_profile,
        stage_key,
        cause,
        unconsumed_inputs,
    }
}

/// Builds a valid [`KdfError`] instance from [`build_kdf_error_constructor_params`].
#[must_use]
pub fn build_kdf_error(overrides: KdfErrorConstructorParamsOverrides) -> KdfError {
    KdfError::try_new(build_kdf_error_constructor_params(overrides)).expect(
        "default or caller-supplied valid KdfErrorConstructorParams satisfy KdfError invariants",
    )
}

/// Optional field overrides for [`build_kdf_error_parts`].
#[derive(Debug, Default)]
pub struct KdfErrorPartsOverrides {
    /// Optional replacement [`KdfDisposition`].
    pub disposition: Option<KdfDisposition>,
    /// Optional replacement nullable [`KdfIdentifier`] member.
    pub member: Option<Option<KdfIdentifier>>,
    /// Optional replacement nullable [`KdfDomainProfile`] context.
    pub domain_profile: Option<Option<KdfDomainProfile>>,
    /// Optional replacement nullable [`StageIdempotencyKey`] context.
    pub stage_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`KdfErrorCause`].
    pub cause: Option<KdfErrorCause>,
    /// Optional replacement [`KdfUnconsumedInputs`].
    pub unconsumed_inputs: Option<KdfUnconsumedInputs>,
}

/// Builds a valid [`KdfErrorParts`] instance with documented valid defaults.
#[must_use]
pub fn build_kdf_error_parts(overrides: KdfErrorPartsOverrides) -> KdfErrorParts {
    let params = build_kdf_error_constructor_params(KdfErrorConstructorParamsOverrides {
        disposition: overrides.disposition,
        member: overrides.member,
        domain_profile: overrides.domain_profile,
        stage_key: overrides.stage_key,
        cause: overrides.cause,
        unconsumed_inputs: overrides.unconsumed_inputs,
    });
    KdfErrorParts {
        disposition: params.disposition,
        member: params.member,
        domain_profile: params.domain_profile,
        stage_key: params.stage_key,
        cause: params.cause,
        unconsumed_inputs: params.unconsumed_inputs,
    }
}

/// Optional field overrides for [`build_kdf_error_try_new_error_parts`] and [`build_kdf_error_try_new_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KdfErrorTryNewErrorPartsOverrides {
    /// Optional replacement [`KdfErrorInvariantError`] reason.
    pub reason: Option<KdfErrorInvariantError>,
    /// Optional replacement preserved [`KdfUnconsumedInputs`].
    pub unconsumed_inputs: Option<KdfUnconsumedInputs>,
}

/// Builds a valid [`KdfErrorTryNewErrorParts`] instance pairing a refusal reason with preserved unconsumed single-use inputs.
#[must_use]
pub fn build_kdf_error_try_new_error_parts(
    overrides: KdfErrorTryNewErrorPartsOverrides,
) -> KdfErrorTryNewErrorParts {
    KdfErrorTryNewErrorParts {
        reason: overrides
            .reason
            .unwrap_or(KdfErrorInvariantError::MissingMemberForOpaqueSource),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
        }),
    }
}

/// Builds a valid [`KdfErrorTryNewError`] instance from [`build_kdf_error_try_new_error_parts`].
#[must_use]
pub fn build_kdf_error_try_new_error(
    overrides: KdfErrorTryNewErrorPartsOverrides,
) -> KdfErrorTryNewError {
    let parts = build_kdf_error_try_new_error_parts(overrides);
    KdfErrorTryNewError {
        reason: parts.reason,
        unconsumed_inputs: Box::new(parts.unconsumed_inputs),
    }
}

/// Optional field overrides for [`build_kdf_unselected_identifier_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KdfUnselectedIdentifierErrorParamsOverrides {
    /// Optional replacement [`KdfPreEffectDisposition`] (defaults to [`KdfPreEffectDisposition::ValueRefusal`]).
    pub disposition: Option<KdfPreEffectDisposition>,
    /// Optional replacement unselected [`KdfIdentifier`] (defaults to [`KdfIdentifier::Blake3Keyed`]).
    pub identifier: Option<KdfIdentifier>,
    /// Optional replacement nullable [`KdfDomainProfile`] context.
    pub domain_profile: Option<Option<KdfDomainProfile>>,
    /// Optional replacement nullable [`StageIdempotencyKey`] context.
    pub stage_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`KdfUnconsumedInputs`].
    pub unconsumed_inputs: Option<KdfUnconsumedInputs>,
}

/// Builds a valid [`KdfUnselectedIdentifierErrorParams`] instance with documented defaults and caller-supplied overrides.
#[must_use]
pub fn build_kdf_unselected_identifier_error_params(
    overrides: KdfUnselectedIdentifierErrorParamsOverrides,
) -> KdfUnselectedIdentifierErrorParams {
    KdfUnselectedIdentifierErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(KdfPreEffectDisposition::ValueRefusal),
        identifier: overrides.identifier.unwrap_or(KdfIdentifier::Blake3Keyed),
        domain_profile: overrides
            .domain_profile
            .unwrap_or(Some(KdfDomainProfile::PublisherRoot)),
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_kdf_receipt_form_refusal_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KdfReceiptFormRefusalErrorParamsOverrides {
    /// Optional replacement [`KdfPreEffectDisposition`] (defaults to [`KdfPreEffectDisposition::ValueRefusal`]).
    pub disposition: Option<KdfPreEffectDisposition>,
    /// Optional replacement nullable [`KdfIdentifier`] member.
    pub member: Option<Option<KdfIdentifier>>,
    /// Optional replacement nullable [`KdfDomainProfile`] context.
    pub domain_profile: Option<Option<KdfDomainProfile>>,
    /// Optional replacement nullable [`StageIdempotencyKey`] context.
    pub stage_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`KdfInputSlot`] (defaults to [`KdfInputSlot::SecondaryKey`]).
    pub expected_slot: Option<KdfInputSlot>,
    /// Optional replacement [`KdfReceiptFormMismatch`].
    pub mismatch: Option<KdfReceiptFormMismatch>,
    /// Optional replacement [`KdfUnconsumedInputs`].
    pub unconsumed_inputs: Option<KdfUnconsumedInputs>,
}

/// Builds a valid [`KdfReceiptFormRefusalErrorParams`] instance with documented defaults and caller-supplied overrides.
#[must_use]
pub fn build_kdf_receipt_form_refusal_error_params(
    overrides: KdfReceiptFormRefusalErrorParamsOverrides,
) -> KdfReceiptFormRefusalErrorParams {
    KdfReceiptFormRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(KdfPreEffectDisposition::ValueRefusal),
        member: overrides.member.unwrap_or(Some(KdfIdentifier::Kmac256)),
        domain_profile: overrides
            .domain_profile
            .unwrap_or(Some(KdfDomainProfile::PublisherRoot)),
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        expected_slot: overrides
            .expected_slot
            .unwrap_or(KdfInputSlot::SecondaryKey),
        mismatch: overrides
            .mismatch
            .unwrap_or(KdfReceiptFormMismatch::MissingSecondaryKey {
                operation_mode: KdfOperationMode::DualPrfCombine,
            }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_kdf_pre_effect_protocol_refusal_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KdfPreEffectProtocolRefusalParamsOverrides {
    /// Optional replacement [`KdfPreEffectDisposition`] (defaults to [`KdfPreEffectDisposition::ValueRefusal`]).
    pub disposition: Option<KdfPreEffectDisposition>,
    /// Optional replacement nullable [`KdfIdentifier`] member.
    pub member: Option<Option<KdfIdentifier>>,
    /// Optional replacement nullable [`KdfDomainProfile`] context.
    pub domain_profile: Option<Option<KdfDomainProfile>>,
    /// Optional replacement nullable [`StageIdempotencyKey`] context.
    pub stage_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`KdfPreEffectProtocolRefusalKind`] (defaults to [`KdfPreEffectProtocolRefusalKind::LiveLeaseConflict`]).
    pub refusal_kind: Option<KdfPreEffectProtocolRefusalKind>,
    /// Optional replacement [`KdfUnconsumedInputs`].
    pub unconsumed_inputs: Option<KdfUnconsumedInputs>,
}

/// Builds a valid [`KdfPreEffectProtocolRefusalParams`] instance with documented defaults and caller-supplied overrides.
#[must_use]
pub fn build_kdf_pre_effect_protocol_refusal_params(
    overrides: KdfPreEffectProtocolRefusalParamsOverrides,
) -> KdfPreEffectProtocolRefusalParams {
    KdfPreEffectProtocolRefusalParams {
        disposition: overrides
            .disposition
            .unwrap_or(KdfPreEffectDisposition::ValueRefusal),
        member: overrides.member.unwrap_or(Some(KdfIdentifier::Kmac256)),
        domain_profile: overrides
            .domain_profile
            .unwrap_or(Some(KdfDomainProfile::PublisherRoot)),
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        refusal_kind: overrides
            .refusal_kind
            .unwrap_or(KdfPreEffectProtocolRefusalKind::LiveLeaseConflict),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_kdf_replayed_failure_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KdfReplayedFailureErrorParamsOverrides {
    /// Optional replacement [`KdfDisposition`] (defaults to [`KdfDisposition::SettledPostEffectFailure`]).
    pub disposition: Option<KdfDisposition>,
    /// Optional replacement nullable [`KdfIdentifier`] member.
    pub member: Option<Option<KdfIdentifier>>,
    /// Optional replacement nullable [`KdfDomainProfile`] context.
    pub domain_profile: Option<Option<KdfDomainProfile>>,
    /// Optional replacement nullable [`StageIdempotencyKey`] context.
    pub stage_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement narrowed [`ObservedSettlementOutcome`].
    pub outcome: Option<ObservedSettlementOutcome>,
}

/// Builds a valid [`KdfReplayedFailureErrorParams`] instance with documented defaults and caller-supplied overrides.
#[must_use]
pub fn build_kdf_replayed_failure_error_params(
    overrides: KdfReplayedFailureErrorParamsOverrides,
) -> KdfReplayedFailureErrorParams {
    KdfReplayedFailureErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(KdfDisposition::SettledPostEffectFailure),
        member: overrides.member.unwrap_or(Some(KdfIdentifier::Kmac256)),
        domain_profile: overrides
            .domain_profile
            .unwrap_or(Some(KdfDomainProfile::PublisherRoot)),
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        outcome: overrides.outcome.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_kdf_pre_effect_member_error_params`].
#[derive(Debug, Default)]
pub struct KdfPreEffectMemberErrorParamsOverrides {
    /// Optional replacement [`KdfPreEffectDisposition`] (defaults to [`KdfPreEffectDisposition::ValueRefusal`]).
    pub disposition: Option<KdfPreEffectDisposition>,
    /// Optional replacement active [`KdfIdentifier`] member (defaults to [`KdfIdentifier::Kmac256`]).
    pub member: Option<KdfIdentifier>,
    /// Optional replacement nullable [`KdfDomainProfile`] context.
    pub domain_profile: Option<Option<KdfDomainProfile>>,
    /// Optional replacement nullable [`StageIdempotencyKey`] context.
    pub stage_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement uniquely owned [`OpaqueKdfMemberError`].
    pub source: Option<OpaqueKdfMemberError>,
    /// Optional replacement [`KdfUnconsumedInputs`].
    pub unconsumed_inputs: Option<KdfUnconsumedInputs>,
}

/// Builds a valid [`KdfPreEffectMemberErrorParams`] instance with documented defaults and caller-supplied overrides.
#[must_use]
pub fn build_kdf_pre_effect_member_error_params(
    overrides: KdfPreEffectMemberErrorParamsOverrides,
) -> KdfPreEffectMemberErrorParams {
    KdfPreEffectMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(KdfPreEffectDisposition::ValueRefusal),
        member: overrides.member.unwrap_or(KdfIdentifier::Kmac256),
        domain_profile: overrides
            .domain_profile
            .unwrap_or(Some(KdfDomainProfile::PublisherRoot)),
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_synthetic_kdf_member_error(
                SyntheticKdfMemberErrorOverrides::default(),
            ))
        }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_kdf_post_custody_member_error_params`].
#[derive(Debug, Default)]
pub struct KdfPostCustodyMemberErrorParamsOverrides {
    /// Optional replacement [`KdfPostCustodyDisposition`] (defaults to [`KdfPostCustodyDisposition::SettledPostEffect`]).
    pub disposition: Option<KdfPostCustodyDisposition>,
    /// Optional replacement active [`KdfIdentifier`] member (defaults to [`KdfIdentifier::Kmac256`]).
    pub member: Option<KdfIdentifier>,
    /// Optional replacement nullable [`KdfDomainProfile`] context.
    pub domain_profile: Option<Option<KdfDomainProfile>>,
    /// Optional replacement nullable [`StageIdempotencyKey`] context.
    pub stage_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement uniquely owned [`OpaqueKdfMemberError`].
    pub source: Option<OpaqueKdfMemberError>,
}

/// Builds a valid [`KdfPostCustodyMemberErrorParams`] instance with documented defaults and caller-supplied overrides.
#[must_use]
pub fn build_kdf_post_custody_member_error_params(
    overrides: KdfPostCustodyMemberErrorParamsOverrides,
) -> KdfPostCustodyMemberErrorParams {
    KdfPostCustodyMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(KdfPostCustodyDisposition::SettledPostEffect),
        member: overrides.member.unwrap_or(KdfIdentifier::Kmac256),
        domain_profile: overrides
            .domain_profile
            .unwrap_or(Some(KdfDomainProfile::PublisherRoot)),
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_synthetic_kdf_member_error(
                SyntheticKdfMemberErrorOverrides::default(),
            ))
        }),
    }
}
