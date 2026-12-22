//! Checked constructors, context and opaque-source accessors, `recovery_action` mapping, and by-move single-use input recovery for [`PaymentError`] and [`PaymentErrorConstructionError`].

use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::declaration::{
    PaymentIdentifier, PaymentLockId, PaymentOperationKind, UnconsumedPaymentInputs,
};

use super::interface::{
    PaymentDisposition, PaymentError, PaymentErrorCause, PaymentErrorConstructionError,
    PaymentErrorConstructionFailureKind, PaymentErrorConstructionReturn, PaymentErrorRecoverySplit,
    PaymentErrorState, PaymentMemberErrorParams, PaymentRecoveryAction, PaymentRefusalDetail,
    PaymentRefusalDetailKind, PaymentRefusalErrorParams,
};

impl PaymentErrorConstructionError {
    /// Returns the closed [`PaymentErrorConstructionFailureKind`] classifying why construction failed.
    #[must_use]
    pub const fn kind(&self) -> PaymentErrorConstructionFailureKind {
        self.kind
    }

    /// Returns `true` when unconsumed single-use inputs were preserved by move inside this refusal.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        self.unconsumed_inputs.is_some()
    }

    /// Projects the closed [`SignedIntentFormDescriptor`] of any preserved unconsumed inputs without reading raw bytes.
    #[must_use]
    pub fn unconsumed_input_form(&self) -> Option<SignedIntentFormDescriptor> {
        self.unconsumed_inputs
            .as_ref()
            .map(UnconsumedPaymentInputs::signed_intent_form)
    }

    /// Borrows any preserved [`UnconsumedPaymentInputs`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> Option<&UnconsumedPaymentInputs> {
        self.unconsumed_inputs.as_ref()
    }

    /// Consumes `self` and returns any preserved [`UnconsumedPaymentInputs`] intact by move.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> Option<UnconsumedPaymentInputs> {
        self.unconsumed_inputs
    }
}

impl PaymentError {
    /// Validates disposition and unconsumed-input recovery compatibility and constructs a member-source [`PaymentError`].
    ///
    /// # Errors
    ///
    /// Returns [`PaymentErrorConstructionError`] (preserving moved [`UnconsumedPaymentInputs`]) when `params.disposition` does not admit unconsumed single-use input recovery and `params.unconsumed_inputs` is `Some(_)`.
    pub fn try_from_member_source(
        params: PaymentMemberErrorParams,
    ) -> PaymentErrorConstructionReturn {
        if !params.disposition.admits_unconsumed_input_recovery()
            && params.unconsumed_inputs.is_some()
        {
            return Err(PaymentErrorConstructionError {
                kind: PaymentErrorConstructionFailureKind::DisallowedUnconsumedInputs {
                    disposition: params.disposition,
                },
                unconsumed_inputs: params.unconsumed_inputs,
            });
        }
        Ok(Self {
            state: Box::new(PaymentErrorState {
                disposition: params.disposition,
                member_id: params.member_id,
                operation_kind: params.operation_kind,
                lock_id: params.lock_id,
                cause: PaymentErrorCause::MemberSource(params.source),
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        })
    }

    /// Validates disposition, refusal-detail compatibility, and unconsumed-input recovery rules and constructs a family-refusal [`PaymentError`].
    ///
    /// # Errors
    ///
    /// Returns [`PaymentErrorConstructionError`] (preserving any moved [`UnconsumedPaymentInputs`]) when `params.detail` is incompatible with `params.disposition` or when unconsumed inputs are attached to a settled or ambiguous in-flight disposition.
    pub fn try_from_refusal_detail(
        params: PaymentRefusalErrorParams,
    ) -> PaymentErrorConstructionReturn {
        if !params.detail.admits_disposition(params.disposition) {
            return Err(PaymentErrorConstructionError {
                kind: PaymentErrorConstructionFailureKind::IncompatibleDispositionForDetail {
                    disposition: params.disposition,
                    detail_kind: params.detail.kind(),
                },
                unconsumed_inputs: params.unconsumed_inputs,
            });
        }
        if !params.disposition.admits_unconsumed_input_recovery()
            && params.unconsumed_inputs.is_some()
        {
            return Err(PaymentErrorConstructionError {
                kind: PaymentErrorConstructionFailureKind::DisallowedUnconsumedInputs {
                    disposition: params.disposition,
                },
                unconsumed_inputs: params.unconsumed_inputs,
            });
        }
        Ok(Self {
            state: Box::new(PaymentErrorState {
                disposition: params.disposition,
                member_id: params.member_id,
                operation_kind: params.operation_kind,
                lock_id: params.lock_id,
                cause: PaymentErrorCause::RefusalDetail(params.detail),
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        })
    }

    /// Returns the concrete-independent [`PaymentDisposition`] classifying this error.
    #[must_use]
    pub const fn disposition(&self) -> PaymentDisposition {
        self.state.disposition
    }

    /// Returns the optional [`PaymentIdentifier`] associated with this error.
    #[must_use]
    pub const fn member_id(&self) -> Option<PaymentIdentifier> {
        self.state.member_id
    }

    /// Returns the optional [`PaymentOperationKind`] associated with this error.
    #[must_use]
    pub const fn operation_kind(&self) -> Option<PaymentOperationKind> {
        self.state.operation_kind
    }

    /// Returns the optional validated [`PaymentLockId`] associated with this error.
    #[must_use]
    pub const fn lock_id(&self) -> Option<PaymentLockId> {
        self.state.lock_id
    }

    /// Returns `true` when this error carries an opaque concrete or adapter member error source.
    #[must_use]
    pub const fn has_member_source(&self) -> bool {
        match &self.state.cause {
            PaymentErrorCause::MemberSource(_) => true,
            PaymentErrorCause::RefusalDetail(_) => false,
        }
    }

    /// Borrows the uniquely owned opaque concrete or adapter member error source, if present.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        match &self.state.cause {
            PaymentErrorCause::MemberSource(source) => Some(source.as_ref()),
            PaymentErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Recovers a typed reference to the opaque member error source when its concrete type matches `E` (`XA-04`).
    #[must_use]
    pub fn downcast_member_source<E: std::error::Error + Send + Sync + 'static>(
        &self,
    ) -> Option<&E> {
        match &self.state.cause {
            PaymentErrorCause::MemberSource(source) => source.downcast_ref::<E>(),
            PaymentErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows the closed family-level [`PaymentRefusalDetail`] when no live member source is present.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&PaymentRefusalDetail> {
        match &self.state.cause {
            PaymentErrorCause::RefusalDetail(detail) => Some(detail),
            PaymentErrorCause::MemberSource(_) => None,
        }
    }

    /// Projects the closed [`PaymentRefusalDetailKind`] when this error carries a [`PaymentRefusalDetail`].
    #[must_use]
    pub const fn refusal_detail_kind(&self) -> Option<PaymentRefusalDetailKind> {
        match &self.state.cause {
            PaymentErrorCause::RefusalDetail(detail) => Some(detail.kind()),
            PaymentErrorCause::MemberSource(_) => None,
        }
    }

    /// Returns the safe, concrete-independent [`PaymentRecoveryAction`] for this error (`XA-04`, `LC-05`, `RO-02`).
    #[must_use]
    pub const fn recovery_action(&self) -> PaymentRecoveryAction {
        match (&self.state.cause, self.state.disposition) {
            (
                PaymentErrorCause::RefusalDetail(PaymentRefusalDetail::ReceiptFormRefusal {
                    ..
                }),
                PaymentDisposition::ValueRefusal | PaymentDisposition::PreEffectFailure,
            ) => PaymentRecoveryAction::FixInputForm,
            (
                PaymentErrorCause::RefusalDetail(PaymentRefusalDetail::ReceiptFormRefusal {
                    ..
                }),
                PaymentDisposition::SettledPostEffectFailure,
            ) => PaymentRecoveryAction::InspectSettledOutcome,
            (
                PaymentErrorCause::RefusalDetail(PaymentRefusalDetail::ReceiptFormRefusal {
                    ..
                }),
                PaymentDisposition::AmbiguousInFlightFailure,
            ) => PaymentRecoveryAction::ReconcileInFlightLease,
            (
                PaymentErrorCause::RefusalDetail(PaymentRefusalDetail::Declaration(_)),
                PaymentDisposition::ValueRefusal
                | PaymentDisposition::PreEffectFailure
                | PaymentDisposition::SettledPostEffectFailure
                | PaymentDisposition::AmbiguousInFlightFailure,
            ) => PaymentRecoveryAction::FixInputForm,
            (
                PaymentErrorCause::RefusalDetail(PaymentRefusalDetail::UnselectedIdentifier {
                    ..
                }),
                PaymentDisposition::ValueRefusal
                | PaymentDisposition::PreEffectFailure
                | PaymentDisposition::SettledPostEffectFailure
                | PaymentDisposition::AmbiguousInFlightFailure,
            ) => PaymentRecoveryAction::VerifyMemberSelection,
            (
                PaymentErrorCause::RefusalDetail(PaymentRefusalDetail::LiveLeaseConflict),
                PaymentDisposition::ValueRefusal
                | PaymentDisposition::PreEffectFailure
                | PaymentDisposition::SettledPostEffectFailure
                | PaymentDisposition::AmbiguousInFlightFailure,
            ) => PaymentRecoveryAction::WaitForActiveLease,
            (
                PaymentErrorCause::RefusalDetail(PaymentRefusalDetail::KeyPayloadMismatch),
                PaymentDisposition::ValueRefusal
                | PaymentDisposition::PreEffectFailure
                | PaymentDisposition::SettledPostEffectFailure
                | PaymentDisposition::AmbiguousInFlightFailure,
            ) => PaymentRecoveryAction::UseFreshIdempotencyKey,
            (
                PaymentErrorCause::RefusalDetail(
                    PaymentRefusalDetail::ReplayedFailure { .. }
                    | PaymentRefusalDetail::AlreadyClaimedSingleUseOutput,
                ),
                PaymentDisposition::ValueRefusal
                | PaymentDisposition::PreEffectFailure
                | PaymentDisposition::SettledPostEffectFailure
                | PaymentDisposition::AmbiguousInFlightFailure,
            ) => PaymentRecoveryAction::InspectSettledOutcome,
            (
                PaymentErrorCause::MemberSource(_),
                PaymentDisposition::ValueRefusal | PaymentDisposition::PreEffectFailure,
            ) => PaymentRecoveryAction::RecoverInputAndRetry,
            (PaymentErrorCause::MemberSource(_), PaymentDisposition::SettledPostEffectFailure) => {
                PaymentRecoveryAction::InspectSettledOutcome
            }
            (PaymentErrorCause::MemberSource(_), PaymentDisposition::AmbiguousInFlightFailure) => {
                PaymentRecoveryAction::ReconcileInFlightLease
            }
        }
    }

    /// Returns `true` when this error holds unconsumed single-use inputs eligible for move recovery.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        self.state.unconsumed_inputs.is_some()
    }

    /// Projects the closed [`SignedIntentFormDescriptor`] of any held unconsumed inputs without reading raw bytes.
    #[must_use]
    pub fn unconsumed_input_form(&self) -> Option<SignedIntentFormDescriptor> {
        self.state
            .unconsumed_inputs
            .as_ref()
            .map(UnconsumedPaymentInputs::signed_intent_form)
    }

    /// Borrows any held [`UnconsumedPaymentInputs`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> Option<&UnconsumedPaymentInputs> {
        self.state.unconsumed_inputs.as_ref()
    }

    /// Consumes `self` and returns any held [`UnconsumedPaymentInputs`] intact by move (`LC-05`, `RO-02`).
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> Option<UnconsumedPaymentInputs> {
        self.state.unconsumed_inputs
    }

    /// Moves any held [`UnconsumedPaymentInputs`] out while keeping the triggering [`PaymentError`] and its opaque member source intact (`LC-05`, `RO-02`, `XA-04`).
    #[must_use]
    pub fn extract_unconsumed_inputs(mut self) -> PaymentErrorRecoverySplit {
        let unconsumed_inputs = self.state.unconsumed_inputs.take();
        PaymentErrorRecoverySplit {
            error: self,
            unconsumed_inputs,
        }
    }
}
