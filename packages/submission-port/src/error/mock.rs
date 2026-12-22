//! Reusable `test-support` opaque member-error fixture [`SampleSubmissionMemberError`] and owned-object `Overrides` / `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentProduct, build_signed_intent_product,
};

use crate::declaration::{SubmissionIdentifier, SubmissionSlotIdentifier};

use super::interface::{
    OpaqueSubmissionMemberError, PreEffectRecoveryAction, PreEffectSubmissionDisposition,
    PreEffectSubmissionRefusalDetail, SubmissionDisposition, SubmissionError,
    SubmissionErrorConstructionError, SubmissionErrorConstructionReason,
    SubmissionErrorRecoverySplit, SubmissionMemberErrorOutcome, SubmissionMemberErrorParams,
    SubmissionRecoveryAction, SubmissionRefusalDetail, SubmissionRefusalErrorParams,
    TypedSubmissionMemberErrorParams, TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
};

const DEFAULT_SAMPLE_MEMBER_ERROR_LABEL: &str = "sample-submission-member-failure";

/// Concrete-independent test-only opaque member error fixture proving downcasting and outer-equality independence across `submission-port` tests without adding concrete variants to [`SubmissionError`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleSubmissionMemberError {
    /// Diagnostic label distinguishing test member-error instances.
    pub label: String,
}

impl Display for SampleSubmissionMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "sample submission member error: {}", self.label)
    }
}

impl Error for SampleSubmissionMemberError {}

/// Optional field overrides for [`build_sample_submission_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleSubmissionMemberErrorOverrides {
    /// Optional replacement diagnostic label.
    pub label: Option<String>,
}

/// Builds a valid [`SampleSubmissionMemberError`] defaulting to `"sample-submission-member-failure"`.
#[must_use]
pub fn build_sample_submission_member_error(
    overrides: SampleSubmissionMemberErrorOverrides,
) -> SampleSubmissionMemberError {
    SampleSubmissionMemberError {
        label: overrides
            .label
            .unwrap_or_else(|| DEFAULT_SAMPLE_MEMBER_ERROR_LABEL.to_owned()),
    }
}

const fn default_recovery_action_for_disposition(
    disposition: SubmissionDisposition,
) -> SubmissionRecoveryAction {
    match disposition {
        SubmissionDisposition::ValueRefusal | SubmissionDisposition::PreEffectFailure => {
            SubmissionRecoveryAction::CorrectInputAndRetry
        }
        SubmissionDisposition::SettledPostEffectFailure => {
            SubmissionRecoveryAction::InspectObservedSettlement
        }
        SubmissionDisposition::AmbiguousInFlightFailure => {
            SubmissionRecoveryAction::ReconcileInFlightSubmission
        }
    }
}

const fn default_disposition_for_refusal_detail(
    detail: &SubmissionRefusalDetail,
) -> SubmissionDisposition {
    match detail {
        SubmissionRefusalDetail::ReplayedFailure { .. }
        | SubmissionRefusalDetail::AlreadyClaimedSingleUseOutput => {
            SubmissionDisposition::SettledPostEffectFailure
        }
        SubmissionRefusalDetail::LiveLeaseConflict => SubmissionDisposition::PreEffectFailure,
        SubmissionRefusalDetail::ReceiptFormRefusal { .. }
        | SubmissionRefusalDetail::UnselectedIdentifier { .. }
        | SubmissionRefusalDetail::KeyPayloadMismatch
        | SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused { .. }
        | SubmissionRefusalDetail::UnsponsorableActionRefused { .. }
        | SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused { .. }
        | SubmissionRefusalDetail::ReplayPolicyRefused { .. }
        | SubmissionRefusalDetail::TlsProfileRefused { .. }
        | SubmissionRefusalDetail::DeclarationValidation(_) => SubmissionDisposition::ValueRefusal,
    }
}

const fn default_identifier_for_refusal_detail(
    detail: &SubmissionRefusalDetail,
) -> Option<SubmissionIdentifier> {
    match detail {
        SubmissionRefusalDetail::UnselectedIdentifier { identifier } => Some(*identifier),
        SubmissionRefusalDetail::ReceiptFormRefusal { .. }
        | SubmissionRefusalDetail::ReplayedFailure { .. }
        | SubmissionRefusalDetail::LiveLeaseConflict
        | SubmissionRefusalDetail::KeyPayloadMismatch
        | SubmissionRefusalDetail::AlreadyClaimedSingleUseOutput
        | SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused { .. }
        | SubmissionRefusalDetail::UnsponsorableActionRefused { .. }
        | SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused { .. }
        | SubmissionRefusalDetail::ReplayPolicyRefused { .. }
        | SubmissionRefusalDetail::TlsProfileRefused { .. }
        | SubmissionRefusalDetail::DeclarationValidation(_) => {
            Some(SubmissionIdentifier::SelfFunded)
        }
    }
}

/// Optional field overrides for [`build_submission_member_error_params`].
#[derive(Debug, Default)]
pub struct SubmissionMemberErrorParamsOverrides {
    /// Optional replacement failure disposition.
    pub disposition: Option<SubmissionDisposition>,
    /// Optional replacement submission route identifier.
    pub identifier: Option<SubmissionIdentifier>,
    /// Optional replacement actionable `XA-04` recovery classification.
    pub recovery_action: Option<SubmissionRecoveryAction>,
    /// Optional replacement uniquely owned opaque member error source.
    pub member_source: Option<OpaqueSubmissionMemberError>,
    /// Optional replacement unconsumed move-only signed intent (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds valid [`SubmissionMemberErrorParams`] aligning unspecified recovery action and single-use input with `disposition`.
#[must_use]
pub fn build_submission_member_error_params(
    overrides: SubmissionMemberErrorParamsOverrides,
) -> SubmissionMemberErrorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(SubmissionDisposition::PreEffectFailure);
    SubmissionMemberErrorParams {
        disposition,
        identifier: overrides
            .identifier
            .unwrap_or(SubmissionIdentifier::SelfFunded),
        recovery_action: overrides
            .recovery_action
            .unwrap_or_else(|| default_recovery_action_for_disposition(disposition)),
        member_source: overrides.member_source.unwrap_or_else(|| {
            Box::new(build_sample_submission_member_error(
                SampleSubmissionMemberErrorOverrides::default(),
            ))
        }),
        unconsumed_signed_intent: overrides.unconsumed_signed_intent.unwrap_or_else(|| {
            if disposition.permits_single_use_recovery() {
                Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                ))
            } else {
                None
            }
        }),
    }
}

/// Optional field overrides for [`build_submission_refusal_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SubmissionRefusalErrorParamsOverrides {
    /// Optional replacement failure disposition.
    pub disposition: Option<SubmissionDisposition>,
    /// Optional replacement attributed route identifier (`Some(None)` clears it).
    pub identifier: Option<Option<SubmissionIdentifier>>,
    /// Optional replacement closed family-level refusal detail.
    pub refusal_detail: Option<SubmissionRefusalDetail>,
    /// Optional replacement unconsumed move-only signed intent (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds valid [`SubmissionRefusalErrorParams`] aligning unspecified disposition, identifier, and single-use input with `refusal_detail`.
#[must_use]
pub fn build_submission_refusal_error_params(
    overrides: SubmissionRefusalErrorParamsOverrides,
) -> SubmissionRefusalErrorParams {
    let refusal_detail =
        overrides
            .refusal_detail
            .unwrap_or(SubmissionRefusalDetail::ReceiptFormRefusal {
                slot: SubmissionSlotIdentifier::SignedIntent,
            });
    let disposition = overrides
        .disposition
        .unwrap_or_else(|| default_disposition_for_refusal_detail(&refusal_detail));
    let identifier = overrides
        .identifier
        .unwrap_or_else(|| default_identifier_for_refusal_detail(&refusal_detail));
    SubmissionRefusalErrorParams {
        disposition,
        identifier,
        refusal_detail,
        unconsumed_signed_intent: overrides.unconsumed_signed_intent.unwrap_or_else(|| {
            if disposition.permits_single_use_recovery() {
                Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                ))
            } else {
                None
            }
        }),
    }
}

/// Optional field overrides for [`build_typed_submission_member_error_params`].
#[derive(Debug, Default)]
pub struct TypedSubmissionMemberErrorParamsOverrides {
    /// Optional replacement submission route identifier.
    pub identifier: Option<SubmissionIdentifier>,
    /// Optional replacement uniquely owned opaque member error source.
    pub member_source: Option<OpaqueSubmissionMemberError>,
    /// Optional replacement typed-state member-error outcome arm.
    pub outcome: Option<SubmissionMemberErrorOutcome>,
}

/// Builds valid [`TypedSubmissionMemberErrorParams`] defaulting to `SelfFunded` `PreEffectFailure` with an unconsumed [`SignedIntentProduct`].
#[must_use]
pub fn build_typed_submission_member_error_params(
    overrides: TypedSubmissionMemberErrorParamsOverrides,
) -> TypedSubmissionMemberErrorParams {
    TypedSubmissionMemberErrorParams {
        identifier: overrides
            .identifier
            .unwrap_or(SubmissionIdentifier::SelfFunded),
        member_source: overrides.member_source.unwrap_or_else(|| {
            Box::new(build_sample_submission_member_error(
                SampleSubmissionMemberErrorOverrides::default(),
            ))
        }),
        outcome: overrides.outcome.unwrap_or_else(|| {
            SubmissionMemberErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            }
        }),
    }
}

/// Optional field overrides for [`build_typed_submission_refusal_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TypedSubmissionRefusalErrorParamsOverrides {
    /// Optional replacement typed-state family refusal payload.
    pub refusal: Option<TypedSubmissionRefusal>,
}

/// Builds valid [`TypedSubmissionRefusalErrorParams`] defaulting to a pre-effect `ValueRefusal` `ReceiptFormRefusal` with an unconsumed [`SignedIntentProduct`].
#[must_use]
pub fn build_typed_submission_refusal_error_params(
    overrides: TypedSubmissionRefusalErrorParamsOverrides,
) -> TypedSubmissionRefusalErrorParams {
    TypedSubmissionRefusalErrorParams {
        refusal: overrides
            .refusal
            .unwrap_or_else(|| TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::SelfFunded),
                detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SignedIntent,
                },
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            }),
    }
}

/// Optional field overrides for [`build_submission_error`].
#[derive(Debug, Default)]
pub struct SubmissionErrorOverrides {
    /// Optional replacement failure disposition.
    pub disposition: Option<SubmissionDisposition>,
    /// Optional replacement attributed route identifier (`Some(None)` clears it for refusal-detail errors).
    pub identifier: Option<Option<SubmissionIdentifier>>,
    /// Optional replacement actionable `XA-04` recovery classification (used when `member_source` is supplied).
    pub recovery_action: Option<SubmissionRecoveryAction>,
    /// Optional replacement closed family-level refusal detail (used when `member_source` is omitted).
    pub refusal_detail: Option<SubmissionRefusalDetail>,
    /// Optional replacement opaque member error source (selects [`SubmissionError::from_member_source`] when supplied).
    pub member_source: Option<OpaqueSubmissionMemberError>,
    /// Optional replacement unconsumed move-only signed intent (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds a valid real [`SubmissionError`] via [`SubmissionError::from_member_source`] (when `member_source` is supplied) or [`SubmissionError::from_refusal_detail`].
#[must_use]
pub fn build_submission_error(overrides: SubmissionErrorOverrides) -> SubmissionError {
    if let Some(member_source) = overrides.member_source {
        let identifier = overrides.identifier.flatten();
        SubmissionError::from_member_source(build_submission_member_error_params(
            SubmissionMemberErrorParamsOverrides {
                disposition: overrides.disposition,
                identifier,
                recovery_action: overrides.recovery_action,
                member_source: Some(member_source),
                unconsumed_signed_intent: overrides.unconsumed_signed_intent,
            },
        ))
        .expect("built SubmissionMemberErrorParams satisfy SubmissionError invariants")
    } else {
        SubmissionError::from_refusal_detail(build_submission_refusal_error_params(
            SubmissionRefusalErrorParamsOverrides {
                disposition: overrides.disposition,
                identifier: overrides.identifier,
                refusal_detail: overrides.refusal_detail,
                unconsumed_signed_intent: overrides.unconsumed_signed_intent,
            },
        ))
        .expect("built SubmissionRefusalErrorParams satisfy SubmissionError invariants")
    }
}

/// Optional field overrides for [`build_submission_error_recovery_split`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SubmissionErrorRecoverySplitOverrides {
    /// Optional replacement [`SubmissionError`] carrying no unconsumed signed intent.
    pub error_without_input: Option<SubmissionError>,
    /// Optional replacement recovered move-only [`SignedIntentProduct`] (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds a valid [`SubmissionErrorRecoverySplit`] pairing an input-free [`SubmissionError`] with an unconsumed [`SignedIntentProduct`].
#[must_use]
pub fn build_submission_error_recovery_split(
    overrides: SubmissionErrorRecoverySplitOverrides,
) -> SubmissionErrorRecoverySplit {
    SubmissionErrorRecoverySplit {
        error_without_input: overrides.error_without_input.unwrap_or_else(|| {
            build_submission_error(SubmissionErrorOverrides {
                unconsumed_signed_intent: Some(None),
                ..Default::default()
            })
        }),
        unconsumed_signed_intent: overrides.unconsumed_signed_intent.unwrap_or_else(|| {
            Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_submission_error_construction_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SubmissionErrorConstructionErrorOverrides {
    /// Optional replacement secret-free [`SubmissionErrorConstructionReason`].
    pub reason: Option<SubmissionErrorConstructionReason>,
    /// Optional replacement preserved unconsumed move-only [`SignedIntentProduct`] (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds a valid [`SubmissionErrorConstructionError`] pairing a settled-disposition single-use refusal with a preserved [`SignedIntentProduct`].
#[must_use]
pub fn build_submission_error_construction_error(
    overrides: SubmissionErrorConstructionErrorOverrides,
) -> SubmissionErrorConstructionError {
    SubmissionErrorConstructionError {
        reason: overrides.reason.unwrap_or(
            SubmissionErrorConstructionReason::SingleUseInputDisallowedForDisposition {
                disposition: SubmissionDisposition::SettledPostEffectFailure,
            },
        ),
        unconsumed_signed_intent: overrides
            .unconsumed_signed_intent
            .unwrap_or_else(|| {
                Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                ))
            })
            .map(Box::new),
    }
}
