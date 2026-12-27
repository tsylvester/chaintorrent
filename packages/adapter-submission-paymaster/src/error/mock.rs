//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for [`super`].

use chain_forms_port::error::{
    ChainFormsError, ChainFormsErrorParamsOverrides, build_chain_forms_error,
};
use chain_port::error::{ChainError, ChainErrorOverrides, build_chain_error};
use clock_port::error::{ClockError, ClockErrorConstructorParamsOverrides, build_clock_error};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentProduct, build_signed_intent_product,
};
use signature_port::error::{
    SignatureError, SignatureErrorConstructorParamsOverrides, build_signature_error,
};
use submission_port::declaration::{
    SubmissionFundingMode, SubmissionOperationKind, SubmissionPaymentClassForm,
};
use submission_port::error::{
    PreEffectRecoveryAction, SubmissionDisposition, SubmissionRecoveryAction,
};

use super::interface::{
    PaymasterErrorBuildError, PaymasterErrorBuildReason, PaymasterErrorOutcome,
    PaymasterErrorRecoverySplit, PaymasterFromChainErrorParams, PaymasterFromChainFormsErrorParams,
    PaymasterFromClockErrorParams, PaymasterFromIdempotencyStoreErrorParams,
    PaymasterFromSignatureErrorParams, PaymasterSponsorshipPolicyFault, PaymasterSubmissionError,
    PaymasterSubmissionErrorKind, PaymasterSubmissionErrorParams,
    TypedPaymasterSubmissionErrorParams,
};

fn default_error_kind() -> PaymasterSubmissionErrorKind {
    PaymasterSubmissionErrorKind::SponsorshipPolicy {
        fault: PaymasterSponsorshipPolicyFault::NonzeroPaidIntent,
        funding_mode: SubmissionFundingMode::Sponsored,
        payment_class: Some(SubmissionPaymentClassForm::NonzeroPaidNative),
        action_kind: None,
        chain_namespace: None,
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

/// Optional field overrides for [`build_typed_paymaster_submission_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TypedPaymasterSubmissionErrorParamsOverrides {
    /// Optional replacement submission operation kind.
    pub operation: Option<SubmissionOperationKind>,
    /// Optional replacement closed paymaster member error cause.
    pub kind: Option<PaymasterSubmissionErrorKind>,
    /// Optional replacement compile-time narrowed outcome.
    pub outcome: Option<PaymasterErrorOutcome>,
}

/// Builds valid [`TypedPaymasterSubmissionErrorParams`] defaulting to `SubmitIntent`, `SponsorshipPolicy(NonzeroPaidIntent)`, and `PreEffectFailure` with an unconsumed [`SignedIntentProduct`].
#[must_use]
pub fn build_typed_paymaster_submission_error_params(
    overrides: TypedPaymasterSubmissionErrorParamsOverrides,
) -> TypedPaymasterSubmissionErrorParams {
    TypedPaymasterSubmissionErrorParams {
        operation: overrides
            .operation
            .unwrap_or(SubmissionOperationKind::SubmitIntent),
        kind: overrides.kind.unwrap_or_else(default_error_kind),
        outcome: overrides
            .outcome
            .unwrap_or_else(|| PaymasterErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            }),
    }
}

/// Optional field overrides for [`build_paymaster_submission_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymasterSubmissionErrorParamsOverrides {
    /// Optional replacement submission operation kind.
    pub operation: Option<SubmissionOperationKind>,
    /// Optional replacement concrete-independent failure disposition.
    pub disposition: Option<SubmissionDisposition>,
    /// Optional replacement actionable `XA-04` recovery action.
    pub recovery_action: Option<SubmissionRecoveryAction>,
    /// Optional replacement closed paymaster member error cause.
    pub kind: Option<PaymasterSubmissionErrorKind>,
    /// Optional replacement unconsumed move-only signed intent (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds valid [`PaymasterSubmissionErrorParams`] aligning unspecified recovery action and single-use input with `disposition`.
#[must_use]
pub fn build_paymaster_submission_error_params(
    overrides: PaymasterSubmissionErrorParamsOverrides,
) -> PaymasterSubmissionErrorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(SubmissionDisposition::PreEffectFailure);
    PaymasterSubmissionErrorParams {
        operation: overrides
            .operation
            .unwrap_or(SubmissionOperationKind::SubmitIntent),
        disposition,
        recovery_action: overrides
            .recovery_action
            .unwrap_or_else(|| default_recovery_action_for_disposition(disposition)),
        kind: overrides.kind.unwrap_or_else(default_error_kind),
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

/// Optional field overrides for [`build_paymaster_from_clock_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymasterFromClockErrorParamsOverrides {
    /// Optional replacement submission operation kind.
    pub operation: Option<SubmissionOperationKind>,
    /// Optional replacement inner [`ClockError`].
    pub source: Option<ClockError>,
    /// Optional replacement unconsumed move-only signed intent (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds valid [`PaymasterFromClockErrorParams`] over [`build_clock_error`].
#[must_use]
pub fn build_paymaster_from_clock_error_params(
    overrides: PaymasterFromClockErrorParamsOverrides,
) -> PaymasterFromClockErrorParams {
    PaymasterFromClockErrorParams {
        operation: overrides
            .operation
            .unwrap_or(SubmissionOperationKind::SubmitIntent),
        source: overrides
            .source
            .unwrap_or_else(|| build_clock_error(ClockErrorConstructorParamsOverrides::default())),
        unconsumed_signed_intent: overrides.unconsumed_signed_intent.unwrap_or_else(|| {
            Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_paymaster_from_idempotency_store_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymasterFromIdempotencyStoreErrorParamsOverrides {
    /// Optional replacement submission operation kind.
    pub operation: Option<SubmissionOperationKind>,
    /// Optional replacement inner [`IdempotencyStoreError`].
    pub source: Option<IdempotencyStoreError>,
    /// Optional replacement unconsumed move-only signed intent (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds valid [`PaymasterFromIdempotencyStoreErrorParams`] over [`build_idempotency_store_error`].
#[must_use]
pub fn build_paymaster_from_idempotency_store_error_params(
    overrides: PaymasterFromIdempotencyStoreErrorParamsOverrides,
) -> PaymasterFromIdempotencyStoreErrorParams {
    PaymasterFromIdempotencyStoreErrorParams {
        operation: overrides
            .operation
            .unwrap_or(SubmissionOperationKind::SubmitIntent),
        source: overrides.source.unwrap_or_else(|| {
            build_idempotency_store_error(IdempotencyStoreErrorOverrides::default())
        }),
        unconsumed_signed_intent: overrides.unconsumed_signed_intent.unwrap_or_else(|| {
            Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_paymaster_from_signature_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymasterFromSignatureErrorParamsOverrides {
    /// Optional replacement submission operation kind.
    pub operation: Option<SubmissionOperationKind>,
    /// Optional replacement inner [`SignatureError`].
    pub source: Option<SignatureError>,
    /// Optional replacement unconsumed move-only signed intent (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds valid [`PaymasterFromSignatureErrorParams`] over [`build_signature_error`].
#[must_use]
pub fn build_paymaster_from_signature_error_params(
    overrides: PaymasterFromSignatureErrorParamsOverrides,
) -> PaymasterFromSignatureErrorParams {
    PaymasterFromSignatureErrorParams {
        operation: overrides
            .operation
            .unwrap_or(SubmissionOperationKind::SubmitIntent),
        source: overrides.source.unwrap_or_else(|| {
            build_signature_error(SignatureErrorConstructorParamsOverrides::default())
        }),
        unconsumed_signed_intent: overrides.unconsumed_signed_intent.unwrap_or_else(|| {
            Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_paymaster_from_chain_forms_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymasterFromChainFormsErrorParamsOverrides {
    /// Optional replacement submission operation kind.
    pub operation: Option<SubmissionOperationKind>,
    /// Optional replacement inner [`ChainFormsError`].
    pub source: Option<ChainFormsError>,
    /// Optional replacement unconsumed move-only signed intent (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds valid [`PaymasterFromChainFormsErrorParams`] over [`build_chain_forms_error`].
#[must_use]
pub fn build_paymaster_from_chain_forms_error_params(
    overrides: PaymasterFromChainFormsErrorParamsOverrides,
) -> PaymasterFromChainFormsErrorParams {
    PaymasterFromChainFormsErrorParams {
        operation: overrides
            .operation
            .unwrap_or(SubmissionOperationKind::SubmitIntent),
        source: overrides
            .source
            .unwrap_or_else(|| build_chain_forms_error(ChainFormsErrorParamsOverrides::default())),
        unconsumed_signed_intent: overrides.unconsumed_signed_intent.unwrap_or_else(|| {
            Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_paymaster_from_chain_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymasterFromChainErrorParamsOverrides {
    /// Optional replacement submission operation kind.
    pub operation: Option<SubmissionOperationKind>,
    /// Optional replacement inner [`ChainError`].
    pub source: Option<ChainError>,
    /// Optional replacement unconsumed move-only signed intent (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds valid [`PaymasterFromChainErrorParams`] over [`build_chain_error`].
#[must_use]
pub fn build_paymaster_from_chain_error_params(
    overrides: PaymasterFromChainErrorParamsOverrides,
) -> PaymasterFromChainErrorParams {
    PaymasterFromChainErrorParams {
        operation: overrides
            .operation
            .unwrap_or(SubmissionOperationKind::SubmitIntent),
        source: overrides
            .source
            .unwrap_or_else(|| build_chain_error(ChainErrorOverrides::default())),
        unconsumed_signed_intent: overrides.unconsumed_signed_intent.unwrap_or_else(|| {
            Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_paymaster_submission_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymasterSubmissionErrorOverrides {
    /// Optional replacement submission operation kind.
    pub operation: Option<SubmissionOperationKind>,
    /// Optional replacement closed paymaster member error cause.
    pub kind: Option<PaymasterSubmissionErrorKind>,
    /// Optional replacement compile-time narrowed outcome.
    pub outcome: Option<PaymasterErrorOutcome>,
}

/// Builds a valid real [`PaymasterSubmissionError`] via [`PaymasterSubmissionError::from_typed`].
#[must_use]
pub fn build_paymaster_submission_error(
    overrides: PaymasterSubmissionErrorOverrides,
) -> PaymasterSubmissionError {
    PaymasterSubmissionError::from_typed(build_typed_paymaster_submission_error_params(
        TypedPaymasterSubmissionErrorParamsOverrides {
            operation: overrides.operation,
            kind: overrides.kind,
            outcome: overrides.outcome,
        },
    ))
}

/// Optional field overrides for [`build_paymaster_error_recovery_split`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymasterErrorRecoverySplitOverrides {
    /// Optional replacement input-free [`PaymasterSubmissionError`].
    pub error_without_input: Option<PaymasterSubmissionError>,
    /// Optional replacement extracted move-only [`SignedIntentProduct`] (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds a valid [`PaymasterErrorRecoverySplit`] pairing an input-free [`PaymasterSubmissionError`] with an unconsumed [`SignedIntentProduct`].
#[must_use]
pub fn build_paymaster_error_recovery_split(
    overrides: PaymasterErrorRecoverySplitOverrides,
) -> PaymasterErrorRecoverySplit {
    PaymasterErrorRecoverySplit {
        error_without_input: overrides.error_without_input.unwrap_or_else(|| {
            build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
                outcome: Some(PaymasterErrorOutcome::PreEffectFailure {
                    recovery_action: PreEffectRecoveryAction::CorrectInputAndRetry,
                    unconsumed_signed_intent: None,
                }),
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

/// Optional field overrides for [`build_paymaster_error_build_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymasterErrorBuildErrorOverrides {
    /// Optional replacement secret-free [`PaymasterErrorBuildReason`].
    pub reason: Option<PaymasterErrorBuildReason>,
    /// Optional replacement preserved move-only [`SignedIntentProduct`] (`Some(None)` clears it).
    pub unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds a valid [`PaymasterErrorBuildError`] pairing a settled-disposition single-use refusal with a preserved [`SignedIntentProduct`].
#[must_use]
pub fn build_paymaster_error_build_error(
    overrides: PaymasterErrorBuildErrorOverrides,
) -> PaymasterErrorBuildError {
    PaymasterErrorBuildError {
        reason: overrides.reason.unwrap_or(
            PaymasterErrorBuildReason::SingleUseInputDisallowedForDisposition {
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
