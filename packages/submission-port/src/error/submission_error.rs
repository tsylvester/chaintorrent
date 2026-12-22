//! [`SubmissionError`] boundary fallible and infallible typed-state constructors, accessors, opaque-source downcasting, and consuming single-use recovery extractors for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    SubmissionIdentifier, is_action_sponsorable_on_free_path,
    signed_intent_single_use_form_descriptor,
};

use super::interface::{
    SubmissionDisposition, SubmissionError, SubmissionErrorCause, SubmissionErrorCauseKind,
    SubmissionErrorConstructionError, SubmissionErrorConstructionReason,
    SubmissionErrorRecoverySplit, SubmissionErrorTryNewReturn, SubmissionMemberErrorOutcome,
    SubmissionMemberErrorParams, SubmissionRecoveryAction, SubmissionRefusalDetail,
    SubmissionRefusalErrorParams, TypedSubmissionMemberErrorParams, TypedSubmissionRefusal,
    TypedSubmissionRefusalErrorParams,
};

#[cfg(any(test, feature = "test-support"))]
pub(super) fn optional_signed_intent_eq(
    left: Option<&SignedIntentProduct>,
    right: Option<&SignedIntentProduct>,
) -> bool {
    left == right
}

#[cfg(not(any(test, feature = "test-support")))]
pub(super) fn optional_signed_intent_eq(
    left: Option<&SignedIntentProduct>,
    right: Option<&SignedIntentProduct>,
) -> bool {
    left.map(SignedIntentProduct::form_descriptor)
        == right.map(SignedIntentProduct::form_descriptor)
}

fn construction_err(
    reason: SubmissionErrorConstructionReason,
    unconsumed_signed_intent: Option<SignedIntentProduct>,
) -> SubmissionErrorConstructionError {
    SubmissionErrorConstructionError {
        reason,
        unconsumed_signed_intent: unconsumed_signed_intent.map(Box::new),
    }
}

fn validate_refusal_detail_invariants(
    identifier: Option<SubmissionIdentifier>,
    refusal_detail: &SubmissionRefusalDetail,
) -> Option<SubmissionErrorConstructionReason> {
    match refusal_detail {
        SubmissionRefusalDetail::UnselectedIdentifier {
            identifier: detail_id,
        } => match identifier {
            Some(ctx_id) if ctx_id != *detail_id => Some(
                SubmissionErrorConstructionReason::UnselectedIdentifierContextMismatch {
                    expected_identifier: *detail_id,
                    actual_identifier: ctx_id,
                },
            ),
            Some(_) | None => None,
        },
        SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
            funding_mode,
            payment_class,
        } => {
            if !payment_class.is_nonzero_paid() || funding_mode.admits_nonzero_paid() {
                Some(
                    SubmissionErrorConstructionReason::NonzeroPaidRefusalPolicyInvalid {
                        funding_mode: *funding_mode,
                        payment_class: *payment_class,
                    },
                )
            } else {
                None
            }
        }
        SubmissionRefusalDetail::UnsponsorableActionRefused { action_kind } => {
            if is_action_sponsorable_on_free_path(*action_kind) {
                Some(
                    SubmissionErrorConstructionReason::UnsponsorableActionIsSponsorable {
                        action_kind: *action_kind,
                    },
                )
            } else {
                None
            }
        }
        SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused { funding_mode } => {
            if !funding_mode.is_sponsored() {
                Some(
                    SubmissionErrorConstructionReason::SponsorshipBudgetRefusalRequiresSponsoredMode {
                        funding_mode: *funding_mode,
                    },
                )
            } else {
                None
            }
        }
        SubmissionRefusalDetail::ReplayPolicyRefused { replay_mode } => {
            if *replay_mode == ReplayKeyingModeIdentifier::IntentCounter {
                Some(
                    SubmissionErrorConstructionReason::ReplayPolicyRefusalDisallowsIntentCounter {
                        replay_mode: *replay_mode,
                    },
                )
            } else {
                None
            }
        }
        SubmissionRefusalDetail::ReceiptFormRefusal { .. }
        | SubmissionRefusalDetail::ReplayedFailure { .. }
        | SubmissionRefusalDetail::LiveLeaseConflict
        | SubmissionRefusalDetail::KeyPayloadMismatch
        | SubmissionRefusalDetail::AlreadyClaimedSingleUseOutput
        | SubmissionRefusalDetail::TlsProfileRefused { .. }
        | SubmissionRefusalDetail::DeclarationValidation(_) => None,
    }
}

impl SubmissionError {
    /// Boundary fallible constructor wrapping a uniquely owned opaque member error source after validating single-use recovery eligibility and recovery-action disposition compatibility.
    pub fn from_member_source(params: SubmissionMemberErrorParams) -> SubmissionErrorTryNewReturn {
        if params.unconsumed_signed_intent.is_some()
            && !params.disposition.permits_single_use_recovery()
        {
            return Err(construction_err(
                SubmissionErrorConstructionReason::SingleUseInputDisallowedForDisposition {
                    disposition: params.disposition,
                },
                params.unconsumed_signed_intent,
            ));
        }
        if !params
            .recovery_action
            .admits_disposition(params.disposition)
        {
            return Err(construction_err(
                SubmissionErrorConstructionReason::RecoveryActionDispositionMismatch {
                    recovery_action: params.recovery_action,
                    disposition: params.disposition,
                },
                params.unconsumed_signed_intent,
            ));
        }
        Ok(Self {
            disposition: params.disposition,
            identifier: Some(params.identifier),
            cause: SubmissionErrorCause::MemberSource(params.member_source),
            recovery_action: params.recovery_action,
            unconsumed_signed_intent: params.unconsumed_signed_intent.map(Box::new),
        })
    }

    /// Boundary fallible constructor wrapping a closed [`SubmissionRefusalDetail`] after validating disposition admission, single-use recovery eligibility, and submission-domain policy consistency.
    pub fn from_refusal_detail(
        params: SubmissionRefusalErrorParams,
    ) -> SubmissionErrorTryNewReturn {
        if !params.refusal_detail.admits_disposition(params.disposition) {
            return Err(construction_err(
                SubmissionErrorConstructionReason::RefusalDetailDispositionMismatch {
                    detail: Box::new(params.refusal_detail),
                    disposition: params.disposition,
                },
                params.unconsumed_signed_intent,
            ));
        }
        if params.unconsumed_signed_intent.is_some()
            && !params.disposition.permits_single_use_recovery()
        {
            return Err(construction_err(
                SubmissionErrorConstructionReason::SingleUseInputDisallowedForDisposition {
                    disposition: params.disposition,
                },
                params.unconsumed_signed_intent,
            ));
        }
        if let Some(reason) =
            validate_refusal_detail_invariants(params.identifier, &params.refusal_detail)
        {
            return Err(construction_err(reason, params.unconsumed_signed_intent));
        }
        let recovery_action = params.refusal_detail.recovery_action();
        Ok(Self {
            disposition: params.disposition,
            identifier: params.identifier,
            cause: SubmissionErrorCause::RefusalDetail(params.refusal_detail),
            recovery_action,
            unconsumed_signed_intent: params.unconsumed_signed_intent.map(Box::new),
        })
    }

    /// Infallible typed-state constructor wrapping a uniquely owned opaque member error source with compile-time-verified disposition, recovery action, and single-use recovery payload.
    #[must_use]
    pub fn from_typed_member_source(params: TypedSubmissionMemberErrorParams) -> Self {
        let (disposition, recovery_action, unconsumed_signed_intent) = match params.outcome {
            SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action,
                unconsumed_signed_intent,
            } => (
                SubmissionDisposition::ValueRefusal,
                recovery_action.into_recovery_action(),
                unconsumed_signed_intent.map(Box::new),
            ),
            SubmissionMemberErrorOutcome::PreEffectFailure {
                recovery_action,
                unconsumed_signed_intent,
            } => (
                SubmissionDisposition::PreEffectFailure,
                recovery_action.into_recovery_action(),
                unconsumed_signed_intent.map(Box::new),
            ),
            SubmissionMemberErrorOutcome::SettledPostEffectFailure { recovery_action } => (
                SubmissionDisposition::SettledPostEffectFailure,
                recovery_action.into_recovery_action(),
                None,
            ),
            SubmissionMemberErrorOutcome::AmbiguousInFlightFailure { recovery_action } => (
                SubmissionDisposition::AmbiguousInFlightFailure,
                recovery_action.into_recovery_action(),
                None,
            ),
        };
        Self {
            disposition,
            identifier: Some(params.identifier),
            cause: SubmissionErrorCause::MemberSource(params.member_source),
            recovery_action,
            unconsumed_signed_intent,
        }
    }

    /// Infallible typed-state constructor wrapping a compile-time-verified family-level [`TypedSubmissionRefusal`].
    #[must_use]
    pub fn from_typed_refusal(params: TypedSubmissionRefusalErrorParams) -> Self {
        let (disposition, identifier, refusal_detail, unconsumed_signed_intent) =
            match params.refusal {
                TypedSubmissionRefusal::PreEffect {
                    disposition,
                    identifier,
                    detail,
                    unconsumed_signed_intent,
                } => (
                    disposition.into_disposition(),
                    identifier,
                    detail.into_refusal_detail(),
                    unconsumed_signed_intent.map(Box::new),
                ),
                TypedSubmissionRefusal::UnselectedIdentifier {
                    disposition,
                    identifier,
                    attribution,
                    unconsumed_signed_intent,
                } => (
                    disposition.into_disposition(),
                    attribution.apply(identifier),
                    SubmissionRefusalDetail::UnselectedIdentifier { identifier },
                    unconsumed_signed_intent.map(Box::new),
                ),
                TypedSubmissionRefusal::PreEffectLiveLeaseConflict {
                    identifier,
                    unconsumed_signed_intent,
                } => (
                    SubmissionDisposition::PreEffectFailure,
                    identifier,
                    SubmissionRefusalDetail::LiveLeaseConflict,
                    unconsumed_signed_intent.map(Box::new),
                ),
                TypedSubmissionRefusal::AmbiguousLiveLeaseConflict { identifier } => (
                    SubmissionDisposition::AmbiguousInFlightFailure,
                    identifier,
                    SubmissionRefusalDetail::LiveLeaseConflict,
                    None,
                ),
                TypedSubmissionRefusal::ReplayedFailure {
                    identifier,
                    outcome,
                } => (
                    SubmissionDisposition::SettledPostEffectFailure,
                    identifier,
                    SubmissionRefusalDetail::ReplayedFailure { outcome },
                    None,
                ),
                TypedSubmissionRefusal::AlreadyClaimedSingleUseOutput { identifier } => (
                    SubmissionDisposition::SettledPostEffectFailure,
                    identifier,
                    SubmissionRefusalDetail::AlreadyClaimedSingleUseOutput,
                    None,
                ),
            };
        let recovery_action = refusal_detail.recovery_action();
        Self {
            disposition,
            identifier,
            cause: SubmissionErrorCause::RefusalDetail(refusal_detail),
            recovery_action,
            unconsumed_signed_intent,
        }
    }

    /// Returns the concrete-independent [`SubmissionDisposition`] classifying this failure.
    #[must_use]
    pub const fn disposition(&self) -> SubmissionDisposition {
        self.disposition
    }

    /// Returns the optional attributed [`SubmissionIdentifier`] for this failure.
    #[must_use]
    pub const fn identifier(&self) -> Option<SubmissionIdentifier> {
        self.identifier
    }

    /// Returns whether this error carries an opaque member source or a closed family-level [`SubmissionRefusalDetail`].
    #[must_use]
    pub const fn cause_kind(&self) -> SubmissionErrorCauseKind {
        match &self.cause {
            SubmissionErrorCause::MemberSource(_) => SubmissionErrorCauseKind::MemberSource,
            SubmissionErrorCause::RefusalDetail(_) => SubmissionErrorCauseKind::RefusalDetail,
        }
    }

    /// Returns the actionable `XA-04` [`SubmissionRecoveryAction`] associated with this error.
    #[must_use]
    pub const fn recovery_action(&self) -> SubmissionRecoveryAction {
        self.recovery_action
    }

    /// Borrows the closed family-level [`SubmissionRefusalDetail`] if `cause_kind()` is [`SubmissionErrorCauseKind::RefusalDetail`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&SubmissionRefusalDetail> {
        match &self.cause {
            SubmissionErrorCause::MemberSource(_) => None,
            SubmissionErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the opaque uniquely owned member error source if `cause_kind()` is [`SubmissionErrorCauseKind::MemberSource`].
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.cause {
            SubmissionErrorCause::MemberSource(source) => Some(source.as_ref()),
            SubmissionErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Recovers a typed reference `&E` to the opaque member error source solely when `self` carries a matching `MemberSource`.
    #[must_use]
    pub fn downcast_member_source<E: Error + Send + Sync + 'static>(&self) -> Option<&E> {
        match &self.cause {
            SubmissionErrorCause::MemberSource(source) => source.downcast_ref::<E>(),
            SubmissionErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows the settled external-service observation solely when this error is a [`SubmissionRefusalDetail::ReplayedFailure`].
    #[must_use]
    pub fn replayed_observed_settlement(&self) -> Option<&ObservedSettlementOutcome> {
        match &self.cause {
            SubmissionErrorCause::RefusalDetail(SubmissionRefusalDetail::ReplayedFailure {
                outcome,
            }) => Some(outcome.as_ref()),
            SubmissionErrorCause::MemberSource(_)
            | SubmissionErrorCause::RefusalDetail(
                SubmissionRefusalDetail::ReceiptFormRefusal { .. }
                | SubmissionRefusalDetail::UnselectedIdentifier { .. }
                | SubmissionRefusalDetail::LiveLeaseConflict
                | SubmissionRefusalDetail::KeyPayloadMismatch
                | SubmissionRefusalDetail::AlreadyClaimedSingleUseOutput
                | SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused { .. }
                | SubmissionRefusalDetail::UnsponsorableActionRefused { .. }
                | SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused { .. }
                | SubmissionRefusalDetail::ReplayPolicyRefused { .. }
                | SubmissionRefusalDetail::TlsProfileRefused { .. }
                | SubmissionRefusalDetail::DeclarationValidation(_),
            ) => None,
        }
    }

    /// Returns `true` when this pre-effect error carries an unconsumed move-only [`SignedIntentProduct`].
    #[must_use]
    pub const fn has_unconsumed_signed_intent(&self) -> bool {
        self.unconsumed_signed_intent.is_some()
    }

    /// Inspects the [`SignedIntentFormDescriptor`] of any held unconsumed [`SignedIntentProduct`] without consuming `self`.
    #[must_use]
    pub fn unconsumed_signed_intent_form(&self) -> Option<SignedIntentFormDescriptor> {
        self.unconsumed_signed_intent
            .as_deref()
            .map(SignedIntentProduct::form_descriptor)
    }

    /// Projects any held unconsumed [`SignedIntentProduct`] through `signed_intent_single_use_form_descriptor` onto [`SingleUseFormDescriptor`].
    #[must_use]
    pub fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_signed_intent_form()
            .map(signed_intent_single_use_form_descriptor)
    }

    /// Consumes `self` by value and moves out any held unconsumed [`SignedIntentProduct`] without cloning.
    #[must_use]
    pub fn into_unconsumed_signed_intent(self) -> Option<SignedIntentProduct> {
        self.unconsumed_signed_intent.map(|boxed| *boxed)
    }

    /// Consumes `self` by value, separating any held [`SignedIntentProduct`] from the preserved diagnostic [`SubmissionError`].
    #[must_use]
    pub fn into_recovery_split(self) -> SubmissionErrorRecoverySplit {
        let Self {
            disposition,
            identifier,
            cause,
            recovery_action,
            unconsumed_signed_intent,
        } = self;
        SubmissionErrorRecoverySplit {
            error_without_input: Self {
                disposition,
                identifier,
                cause,
                recovery_action,
                unconsumed_signed_intent: None,
            },
            unconsumed_signed_intent: unconsumed_signed_intent.map(|boxed| *boxed),
        }
    }
}
