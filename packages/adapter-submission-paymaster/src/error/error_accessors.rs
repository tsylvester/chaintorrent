//! Read-only accessors, typed inner-error borrows, single-use inspectors, and consuming extractors for [`super::PaymasterSubmissionError`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use chain_forms_port::error::ChainFormsError;
use chain_port::error::ChainError;
use clock_port::error::ClockError;
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct,
};
use signature_port::error::SignatureError;
use submission_port::declaration::{
    SubmissionOperationKind, signed_intent_single_use_form_descriptor,
};
use submission_port::error::{SubmissionDisposition, SubmissionRecoveryAction};

use crate::declaration::PaymasterDeclarationError;

use super::interface::{
    PaymasterErrorRecoverySplit, PaymasterFailureCategory, PaymasterInnerFamily,
    PaymasterStoredOutcome, PaymasterSubmissionError, PaymasterSubmissionErrorKind,
};

struct InnerErrorRefs<'a> {
    declaration: Option<&'a PaymasterDeclarationError>,
    clock: Option<&'a ClockError>,
    idempotency_store: Option<&'a IdempotencyStoreError>,
    signature: Option<&'a SignatureError>,
    chain_forms: Option<&'a ChainFormsError>,
    chain: Option<&'a ChainError>,
}

impl InnerErrorRefs<'_> {
    const EMPTY: Self = Self {
        declaration: None,
        clock: None,
        idempotency_store: None,
        signature: None,
        chain_forms: None,
        chain: None,
    };
}

impl PaymasterSubmissionError {
    /// Returns the submission operation during which this error occurred.
    #[must_use]
    pub const fn operation(&self) -> SubmissionOperationKind {
        self.operation
    }

    /// Returns the concrete-independent [`SubmissionDisposition`] of this error.
    #[must_use]
    pub const fn disposition(&self) -> SubmissionDisposition {
        match &self.outcome {
            PaymasterStoredOutcome::ValueRefusal { .. } => SubmissionDisposition::ValueRefusal,
            PaymasterStoredOutcome::PreEffectFailure { .. } => {
                SubmissionDisposition::PreEffectFailure
            }
            PaymasterStoredOutcome::SettledPostEffectFailure { .. } => {
                SubmissionDisposition::SettledPostEffectFailure
            }
            PaymasterStoredOutcome::AmbiguousInFlightFailure { .. } => {
                SubmissionDisposition::AmbiguousInFlightFailure
            }
        }
    }

    /// Returns the actionable `XA-04` [`SubmissionRecoveryAction`] for this error.
    #[must_use]
    pub const fn recovery_action(&self) -> SubmissionRecoveryAction {
        match &self.outcome {
            PaymasterStoredOutcome::ValueRefusal {
                recovery_action, ..
            } => recovery_action.into_recovery_action(),
            PaymasterStoredOutcome::PreEffectFailure {
                recovery_action, ..
            } => recovery_action.into_recovery_action(),
            PaymasterStoredOutcome::SettledPostEffectFailure { recovery_action } => {
                recovery_action.into_recovery_action()
            }
            PaymasterStoredOutcome::AmbiguousInFlightFailure { recovery_action } => {
                recovery_action.into_recovery_action()
            }
        }
    }

    /// Returns the top-level [`PaymasterFailureCategory`] of this error's cause.
    #[must_use]
    pub const fn category(&self) -> PaymasterFailureCategory {
        self.kind.category()
    }

    /// Returns the declared [`PaymasterInnerFamily`] when this error wraps an inner family error.
    #[must_use]
    pub const fn inner_family(&self) -> Option<PaymasterInnerFamily> {
        self.kind.inner_family()
    }

    /// Borrows the closed [`PaymasterSubmissionErrorKind`] cause of this error.
    #[must_use]
    pub const fn kind(&self) -> &PaymasterSubmissionErrorKind {
        &self.kind
    }

    fn inner_refs(&self) -> InnerErrorRefs<'_> {
        let mut refs = InnerErrorRefs::EMPTY;
        match &self.kind {
            PaymasterSubmissionErrorKind::Declaration(err) => refs.declaration = Some(err),
            PaymasterSubmissionErrorKind::Clock(err) => refs.clock = Some(err.as_ref()),
            PaymasterSubmissionErrorKind::IdempotencyStore(err) => {
                refs.idempotency_store = Some(err.as_ref());
            }
            PaymasterSubmissionErrorKind::Signature(err) => refs.signature = Some(err.as_ref()),
            PaymasterSubmissionErrorKind::ChainForms(err) => {
                refs.chain_forms = Some(err.as_ref());
            }
            PaymasterSubmissionErrorKind::Chain(err) => refs.chain = Some(err.as_ref()),
            PaymasterSubmissionErrorKind::SponsorshipPolicy { .. }
            | PaymasterSubmissionErrorKind::TlsChannelRejected { .. }
            | PaymasterSubmissionErrorKind::WireTransport { .. } => {}
        }
        refs
    }

    /// Borrows the preserved [`PaymasterDeclarationError`] when `kind` is `Declaration`.
    #[must_use]
    pub fn declaration_error(&self) -> Option<&PaymasterDeclarationError> {
        self.inner_refs().declaration
    }

    /// Borrows the preserved [`ClockError`] when `kind` is `Clock`.
    #[must_use]
    pub fn clock_error(&self) -> Option<&ClockError> {
        self.inner_refs().clock
    }

    /// Borrows the preserved [`IdempotencyStoreError`] when `kind` is `IdempotencyStore`.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        self.inner_refs().idempotency_store
    }

    /// Borrows the preserved [`SignatureError`] when `kind` is `Signature`.
    #[must_use]
    pub fn signature_error(&self) -> Option<&SignatureError> {
        self.inner_refs().signature
    }

    /// Borrows the preserved [`ChainFormsError`] when `kind` is `ChainForms`.
    #[must_use]
    pub fn chain_forms_error(&self) -> Option<&ChainFormsError> {
        self.inner_refs().chain_forms
    }

    /// Borrows the preserved [`ChainError`] when `kind` is `Chain`.
    #[must_use]
    pub fn chain_error(&self) -> Option<&ChainError> {
        self.inner_refs().chain
    }

    fn unconsumed_signed_intent_ref(&self) -> Option<&SignedIntentProduct> {
        match &self.outcome {
            PaymasterStoredOutcome::ValueRefusal {
                unconsumed_signed_intent,
                ..
            }
            | PaymasterStoredOutcome::PreEffectFailure {
                unconsumed_signed_intent,
                ..
            } => unconsumed_signed_intent.as_deref(),
            PaymasterStoredOutcome::SettledPostEffectFailure { .. }
            | PaymasterStoredOutcome::AmbiguousInFlightFailure { .. } => None,
        }
    }

    /// Returns `true` when this error carries an unconsumed move-only [`SignedIntentProduct`].
    #[must_use]
    pub const fn has_unconsumed_signed_intent(&self) -> bool {
        match &self.outcome {
            PaymasterStoredOutcome::ValueRefusal {
                unconsumed_signed_intent,
                ..
            }
            | PaymasterStoredOutcome::PreEffectFailure {
                unconsumed_signed_intent,
                ..
            } => unconsumed_signed_intent.is_some(),
            PaymasterStoredOutcome::SettledPostEffectFailure { .. }
            | PaymasterStoredOutcome::AmbiguousInFlightFailure { .. } => false,
        }
    }

    /// Projects the [`SignedIntentFormDescriptor`] of any carried [`SignedIntentProduct`] without consuming it.
    #[must_use]
    pub fn unconsumed_signed_intent_form(&self) -> Option<SignedIntentFormDescriptor> {
        self.unconsumed_signed_intent_ref()
            .map(SignedIntentProduct::form_descriptor)
    }

    /// Projects the [`SingleUseFormDescriptor`] of any carried [`SignedIntentProduct`] without consuming it.
    #[must_use]
    pub fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_signed_intent_form()
            .map(signed_intent_single_use_form_descriptor)
    }

    /// Consumes this error and extracts any carried move-only [`SignedIntentProduct`] by value.
    #[must_use]
    pub fn into_unconsumed_signed_intent(self) -> Option<SignedIntentProduct> {
        self.into_recovery_split().unconsumed_signed_intent
    }

    /// Splits any carried move-only [`SignedIntentProduct`] out of this error, leaving `error_without_input` intent-free.
    #[must_use]
    pub fn into_recovery_split(self) -> PaymasterErrorRecoverySplit {
        let (outcome_without_input, extracted) = match self.outcome {
            PaymasterStoredOutcome::ValueRefusal {
                recovery_action,
                unconsumed_signed_intent,
            } => (
                PaymasterStoredOutcome::ValueRefusal {
                    recovery_action,
                    unconsumed_signed_intent: None,
                },
                unconsumed_signed_intent.map(|boxed| *boxed),
            ),
            PaymasterStoredOutcome::PreEffectFailure {
                recovery_action,
                unconsumed_signed_intent,
            } => (
                PaymasterStoredOutcome::PreEffectFailure {
                    recovery_action,
                    unconsumed_signed_intent: None,
                },
                unconsumed_signed_intent.map(|boxed| *boxed),
            ),
            PaymasterStoredOutcome::SettledPostEffectFailure { recovery_action } => (
                PaymasterStoredOutcome::SettledPostEffectFailure { recovery_action },
                None,
            ),
            PaymasterStoredOutcome::AmbiguousInFlightFailure { recovery_action } => (
                PaymasterStoredOutcome::AmbiguousInFlightFailure { recovery_action },
                None,
            ),
        };
        PaymasterErrorRecoverySplit {
            error_without_input: Self {
                operation: self.operation,
                kind: self.kind,
                outcome: outcome_without_input,
            },
            unconsumed_signed_intent: extracted,
        }
    }
}
