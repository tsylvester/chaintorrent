//! Constructors, explicit inner-family lifts, and infallible `SubmissionError` lifting for [`super`].

use chain_forms_port::error::ChainFormsDisposition;
use chain_port::error::ChainDisposition;
use clock_port::error::ClockDisposition;
use idempotency_store_port::error::IdempotencyStoreDisposition;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct,
};
use signature_port::error::SignatureDisposition;
use submission_port::declaration::SubmissionOperationKind;
use submission_port::error::{
    AmbiguousInFlightRecoveryAction, PreEffectRecoveryAction, SettledPostEffectRecoveryAction,
    SubmissionDisposition, SubmissionError, SubmissionMemberErrorOutcome, SubmissionRecoveryAction,
    TypedSubmissionMemberErrorParams, ValueRefusalRecoveryAction,
};

use crate::declaration::PAYMASTER_SUBMISSION_IDENTIFIER;

use super::interface::{
    PaymasterErrorBuildError, PaymasterErrorBuildReason, PaymasterErrorOutcome,
    PaymasterFailureCategory, PaymasterFromChainErrorParams, PaymasterFromChainFormsErrorParams,
    PaymasterFromClockErrorParams, PaymasterFromIdempotencyStoreErrorParams,
    PaymasterFromSignatureErrorParams, PaymasterInnerFamily, PaymasterStoredOutcome,
    PaymasterSubmissionError, PaymasterSubmissionErrorKind, PaymasterSubmissionErrorParams,
    PaymasterSubmissionErrorTryNewReturn, TypedPaymasterSubmissionErrorParams,
};

impl PaymasterSubmissionErrorKind {
    /// Returns the top-level [`PaymasterFailureCategory`] for this cause variant.
    #[must_use]
    pub const fn category(&self) -> PaymasterFailureCategory {
        match self {
            Self::Declaration(_) => PaymasterFailureCategory::Declaration,
            Self::SponsorshipPolicy { .. } => PaymasterFailureCategory::SponsorshipPolicy,
            Self::TlsChannelRejected { .. } => PaymasterFailureCategory::TlsChannel,
            Self::WireTransport { .. } => PaymasterFailureCategory::WireTransport,
            Self::Clock(_)
            | Self::IdempotencyStore(_)
            | Self::Signature(_)
            | Self::ChainForms(_)
            | Self::Chain(_) => PaymasterFailureCategory::InnerFamily,
        }
    }

    /// Returns the declared [`PaymasterInnerFamily`] when this cause wraps an inner family error.
    #[must_use]
    pub const fn inner_family(&self) -> Option<PaymasterInnerFamily> {
        match self {
            Self::Declaration(_)
            | Self::SponsorshipPolicy { .. }
            | Self::TlsChannelRejected { .. }
            | Self::WireTransport { .. } => None,
            Self::Clock(_) => Some(PaymasterInnerFamily::Clock),
            Self::IdempotencyStore(_) => Some(PaymasterInnerFamily::IdempotencyStore),
            Self::Signature(_) => Some(PaymasterInnerFamily::Signature),
            Self::ChainForms(_) => Some(PaymasterInnerFamily::ChainForms),
            Self::Chain(_) => Some(PaymasterInnerFamily::Chain),
        }
    }
}

impl PaymasterErrorBuildError {
    /// Borrows the secret-free construction refusal reason.
    #[must_use]
    pub const fn reason(&self) -> &PaymasterErrorBuildReason {
        &self.reason
    }

    /// Projects the [`SignedIntentFormDescriptor`] of any preserved move-only [`SignedIntentProduct`] without consuming it.
    #[must_use]
    pub fn unconsumed_signed_intent_form(&self) -> Option<SignedIntentFormDescriptor> {
        self.unconsumed_signed_intent
            .as_deref()
            .map(SignedIntentProduct::form_descriptor)
    }

    /// Consumes this build error and returns any preserved move-only [`SignedIntentProduct`] by value.
    #[must_use]
    pub fn into_unconsumed_signed_intent(self) -> Option<SignedIntentProduct> {
        self.unconsumed_signed_intent.map(|boxed| *boxed)
    }
}

fn mismatch_err(
    recovery_action: SubmissionRecoveryAction,
    disposition: SubmissionDisposition,
    unconsumed_signed_intent: Option<SignedIntentProduct>,
) -> PaymasterErrorBuildError {
    PaymasterErrorBuildError {
        reason: PaymasterErrorBuildReason::RecoveryActionDispositionMismatch {
            recovery_action,
            disposition,
        },
        unconsumed_signed_intent: unconsumed_signed_intent.map(Box::new),
    }
}

fn disallowed_single_use_err(
    disposition: SubmissionDisposition,
    unconsumed_signed_intent: Option<SignedIntentProduct>,
) -> PaymasterErrorBuildError {
    PaymasterErrorBuildError {
        reason: PaymasterErrorBuildReason::SingleUseInputDisallowedForDisposition { disposition },
        unconsumed_signed_intent: unconsumed_signed_intent.map(Box::new),
    }
}

const fn narrow_value_refusal(
    action: SubmissionRecoveryAction,
) -> Option<ValueRefusalRecoveryAction> {
    use SubmissionRecoveryAction as A;
    use ValueRefusalRecoveryAction as V;
    match action {
        A::CorrectInputAndRetry => Some(V::CorrectInputAndRetry),
        A::FundSelfFundedRoute => Some(V::FundSelfFundedRoute),
        A::QueueUntilSponsorshipReturns => Some(V::QueueUntilSponsorshipReturns),
        A::UseFreshIdempotencyKey => Some(V::UseFreshIdempotencyKey),
        A::InspectMemberDiagnostics => Some(V::InspectMemberDiagnostics),
        A::ReconcileInFlightSubmission
        | A::AwaitActiveLeaseResolution
        | A::InspectObservedSettlement => None,
    }
}

const fn narrow_pre_effect(action: SubmissionRecoveryAction) -> Option<PreEffectRecoveryAction> {
    use PreEffectRecoveryAction as P;
    use SubmissionRecoveryAction as A;
    match action {
        A::CorrectInputAndRetry => Some(P::CorrectInputAndRetry),
        A::FundSelfFundedRoute => Some(P::FundSelfFundedRoute),
        A::QueueUntilSponsorshipReturns => Some(P::QueueUntilSponsorshipReturns),
        A::UseFreshIdempotencyKey => Some(P::UseFreshIdempotencyKey),
        A::AwaitActiveLeaseResolution => Some(P::AwaitActiveLeaseResolution),
        A::InspectMemberDiagnostics => Some(P::InspectMemberDiagnostics),
        A::ReconcileInFlightSubmission | A::InspectObservedSettlement => None,
    }
}

const fn narrow_settled(
    action: SubmissionRecoveryAction,
) -> Option<SettledPostEffectRecoveryAction> {
    use SettledPostEffectRecoveryAction as S;
    use SubmissionRecoveryAction as A;
    match action {
        A::UseFreshIdempotencyKey => Some(S::UseFreshIdempotencyKey),
        A::InspectObservedSettlement => Some(S::InspectObservedSettlement),
        A::InspectMemberDiagnostics => Some(S::InspectMemberDiagnostics),
        A::CorrectInputAndRetry
        | A::FundSelfFundedRoute
        | A::QueueUntilSponsorshipReturns
        | A::ReconcileInFlightSubmission
        | A::AwaitActiveLeaseResolution => None,
    }
}

const fn narrow_ambiguous(
    action: SubmissionRecoveryAction,
) -> Option<AmbiguousInFlightRecoveryAction> {
    use AmbiguousInFlightRecoveryAction as M;
    use SubmissionRecoveryAction as A;
    match action {
        A::ReconcileInFlightSubmission => Some(M::ReconcileInFlightSubmission),
        A::AwaitActiveLeaseResolution => Some(M::AwaitActiveLeaseResolution),
        A::InspectMemberDiagnostics => Some(M::InspectMemberDiagnostics),
        A::CorrectInputAndRetry
        | A::FundSelfFundedRoute
        | A::QueueUntilSponsorshipReturns
        | A::UseFreshIdempotencyKey
        | A::InspectObservedSettlement => None,
    }
}

fn narrow_outcome(
    disposition: SubmissionDisposition,
    recovery_action: SubmissionRecoveryAction,
    unconsumed_signed_intent: Option<SignedIntentProduct>,
) -> Result<PaymasterStoredOutcome, PaymasterErrorBuildError> {
    if unconsumed_signed_intent.is_some() && !disposition.permits_single_use_recovery() {
        return Err(disallowed_single_use_err(
            disposition,
            unconsumed_signed_intent,
        ));
    }
    if !recovery_action.admits_disposition(disposition) {
        return Err(mismatch_err(
            recovery_action,
            disposition,
            unconsumed_signed_intent,
        ));
    }
    match disposition {
        SubmissionDisposition::ValueRefusal => match narrow_value_refusal(recovery_action) {
            Some(recovery_action) => Ok(PaymasterStoredOutcome::ValueRefusal {
                recovery_action,
                unconsumed_signed_intent: unconsumed_signed_intent.map(Box::new),
            }),
            None => Err(mismatch_err(
                recovery_action,
                disposition,
                unconsumed_signed_intent,
            )),
        },
        SubmissionDisposition::PreEffectFailure => match narrow_pre_effect(recovery_action) {
            Some(recovery_action) => Ok(PaymasterStoredOutcome::PreEffectFailure {
                recovery_action,
                unconsumed_signed_intent: unconsumed_signed_intent.map(Box::new),
            }),
            None => Err(mismatch_err(
                recovery_action,
                disposition,
                unconsumed_signed_intent,
            )),
        },
        SubmissionDisposition::SettledPostEffectFailure => match narrow_settled(recovery_action) {
            Some(recovery_action) => {
                Ok(PaymasterStoredOutcome::SettledPostEffectFailure { recovery_action })
            }
            None => Err(mismatch_err(
                recovery_action,
                disposition,
                unconsumed_signed_intent,
            )),
        },
        SubmissionDisposition::AmbiguousInFlightFailure => {
            match narrow_ambiguous(recovery_action) {
                Some(recovery_action) => {
                    Ok(PaymasterStoredOutcome::AmbiguousInFlightFailure { recovery_action })
                }
                None => Err(mismatch_err(
                    recovery_action,
                    disposition,
                    unconsumed_signed_intent,
                )),
            }
        }
    }
}

fn lift_by_disposition(
    operation: SubmissionOperationKind,
    disposition: SubmissionDisposition,
    kind: PaymasterSubmissionErrorKind,
    unconsumed_signed_intent: Option<SignedIntentProduct>,
) -> PaymasterSubmissionErrorTryNewReturn {
    if unconsumed_signed_intent.is_some() && !disposition.permits_single_use_recovery() {
        return Err(disallowed_single_use_err(
            disposition,
            unconsumed_signed_intent,
        ));
    }
    let outcome = match disposition {
        SubmissionDisposition::ValueRefusal => PaymasterStoredOutcome::ValueRefusal {
            recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
            unconsumed_signed_intent: unconsumed_signed_intent.map(Box::new),
        },
        SubmissionDisposition::PreEffectFailure => PaymasterStoredOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
            unconsumed_signed_intent: unconsumed_signed_intent.map(Box::new),
        },
        SubmissionDisposition::SettledPostEffectFailure => {
            PaymasterStoredOutcome::SettledPostEffectFailure {
                recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
            }
        }
        SubmissionDisposition::AmbiguousInFlightFailure => {
            PaymasterStoredOutcome::AmbiguousInFlightFailure {
                recovery_action: AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
            }
        }
    };
    Ok(PaymasterSubmissionError {
        operation,
        kind,
        outcome,
    })
}

macro_rules! map_inner_disposition {
    ($ty:ident, $value:expr) => {
        match $value {
            $ty::ValueRefusal => SubmissionDisposition::ValueRefusal,
            $ty::PreEffectFailure => SubmissionDisposition::PreEffectFailure,
            $ty::SettledPostEffectFailure => SubmissionDisposition::SettledPostEffectFailure,
            $ty::AmbiguousInFlightFailure => SubmissionDisposition::AmbiguousInFlightFailure,
        }
    };
}

impl PaymasterSubmissionError {
    /// Constructs a [`PaymasterSubmissionError`] infallibly from compile-time narrowed [`TypedPaymasterSubmissionErrorParams`].
    #[must_use]
    pub fn from_typed(params: TypedPaymasterSubmissionErrorParams) -> Self {
        let outcome = match params.outcome {
            PaymasterErrorOutcome::ValueRefusal {
                recovery_action,
                unconsumed_signed_intent,
            } => PaymasterStoredOutcome::ValueRefusal {
                recovery_action,
                unconsumed_signed_intent: unconsumed_signed_intent.map(Box::new),
            },
            PaymasterErrorOutcome::PreEffectFailure {
                recovery_action,
                unconsumed_signed_intent,
            } => PaymasterStoredOutcome::PreEffectFailure {
                recovery_action,
                unconsumed_signed_intent: unconsumed_signed_intent.map(Box::new),
            },
            PaymasterErrorOutcome::SettledPostEffectFailure { recovery_action } => {
                PaymasterStoredOutcome::SettledPostEffectFailure { recovery_action }
            }
            PaymasterErrorOutcome::AmbiguousInFlightFailure { recovery_action } => {
                PaymasterStoredOutcome::AmbiguousInFlightFailure { recovery_action }
            }
        };
        Self {
            operation: params.operation,
            kind: params.kind,
            outcome,
        }
    }

    /// Validates disposition, recovery action, and single-use recovery eligibility and constructs a [`PaymasterSubmissionError`].
    pub fn try_new(params: PaymasterSubmissionErrorParams) -> PaymasterSubmissionErrorTryNewReturn {
        let outcome = narrow_outcome(
            params.disposition,
            params.recovery_action,
            params.unconsumed_signed_intent,
        )?;
        Ok(Self {
            operation: params.operation,
            kind: params.kind,
            outcome,
        })
    }

    /// Lifts a [`clock_port::error::ClockError`] into [`PaymasterSubmissionError`], preserving the inner error unchanged.
    pub fn from_clock_error(
        params: PaymasterFromClockErrorParams,
    ) -> PaymasterSubmissionErrorTryNewReturn {
        let disposition = map_inner_disposition!(ClockDisposition, params.source.disposition());
        lift_by_disposition(
            params.operation,
            disposition,
            PaymasterSubmissionErrorKind::Clock(Box::new(params.source)),
            params.unconsumed_signed_intent,
        )
    }

    /// Lifts an [`idempotency_store_port::error::IdempotencyStoreError`] into [`PaymasterSubmissionError`], preserving the inner error unchanged.
    pub fn from_idempotency_store_error(
        params: PaymasterFromIdempotencyStoreErrorParams,
    ) -> PaymasterSubmissionErrorTryNewReturn {
        let disposition =
            map_inner_disposition!(IdempotencyStoreDisposition, params.source.disposition());
        lift_by_disposition(
            params.operation,
            disposition,
            PaymasterSubmissionErrorKind::IdempotencyStore(Box::new(params.source)),
            params.unconsumed_signed_intent,
        )
    }

    /// Lifts a [`signature_port::error::SignatureError`] into [`PaymasterSubmissionError`], preserving the inner error unchanged.
    pub fn from_signature_error(
        params: PaymasterFromSignatureErrorParams,
    ) -> PaymasterSubmissionErrorTryNewReturn {
        let disposition = map_inner_disposition!(SignatureDisposition, params.source.disposition());
        lift_by_disposition(
            params.operation,
            disposition,
            PaymasterSubmissionErrorKind::Signature(Box::new(params.source)),
            params.unconsumed_signed_intent,
        )
    }

    /// Lifts a [`chain_forms_port::error::ChainFormsError`] into [`PaymasterSubmissionError`], preserving the inner error unchanged.
    pub fn from_chain_forms_error(
        params: PaymasterFromChainFormsErrorParams,
    ) -> PaymasterSubmissionErrorTryNewReturn {
        let disposition =
            map_inner_disposition!(ChainFormsDisposition, params.source.disposition());
        lift_by_disposition(
            params.operation,
            disposition,
            PaymasterSubmissionErrorKind::ChainForms(Box::new(params.source)),
            params.unconsumed_signed_intent,
        )
    }

    /// Lifts a [`chain_port::error::ChainError`] into [`PaymasterSubmissionError`], preserving the inner error unchanged.
    pub fn from_chain_error(
        params: PaymasterFromChainErrorParams,
    ) -> PaymasterSubmissionErrorTryNewReturn {
        let disposition = map_inner_disposition!(ChainDisposition, params.source.disposition());
        lift_by_disposition(
            params.operation,
            disposition,
            PaymasterSubmissionErrorKind::Chain(Box::new(params.source)),
            params.unconsumed_signed_intent,
        )
    }

    /// Lifts this [`PaymasterSubmissionError`] infallibly into [`SubmissionError`] under [`PAYMASTER_SUBMISSION_IDENTIFIER`].
    #[must_use]
    pub fn into_submission_error(self) -> SubmissionError {
        let split = self.into_recovery_split();
        let outcome = match &split.error_without_input.outcome {
            PaymasterStoredOutcome::ValueRefusal {
                recovery_action, ..
            } => SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action: *recovery_action,
                unconsumed_signed_intent: split.unconsumed_signed_intent,
            },
            PaymasterStoredOutcome::PreEffectFailure {
                recovery_action, ..
            } => SubmissionMemberErrorOutcome::PreEffectFailure {
                recovery_action: *recovery_action,
                unconsumed_signed_intent: split.unconsumed_signed_intent,
            },
            PaymasterStoredOutcome::SettledPostEffectFailure { recovery_action } => {
                SubmissionMemberErrorOutcome::SettledPostEffectFailure {
                    recovery_action: *recovery_action,
                }
            }
            PaymasterStoredOutcome::AmbiguousInFlightFailure { recovery_action } => {
                SubmissionMemberErrorOutcome::AmbiguousInFlightFailure {
                    recovery_action: *recovery_action,
                }
            }
        };
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: PAYMASTER_SUBMISSION_IDENTIFIER,
            member_source: Box::new(split.error_without_input),
            outcome,
        })
    }
}

impl From<PaymasterSubmissionError> for SubmissionError {
    fn from(value: PaymasterSubmissionError) -> Self {
        value.into_submission_error()
    }
}
