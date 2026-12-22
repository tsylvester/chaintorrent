//! Infallible constructors, inspection, opaque-source downcasting, and consuming by-value single-use recovery for [`IdentityStageErrorIdentifierError`] and [`IdentityStageError`].

use std::error::Error;

use crate::declaration::IdentityStageUnconsumedInputs;

use super::interface::{
    IdentityStageDisposition, IdentityStageError, IdentityStageErrorCause,
    IdentityStageErrorDomain, IdentityStageErrorIdentifierError, IdentityStageFailedCapability,
    IdentityStagePostEffectMemberErrorParams, IdentityStagePostEffectMemberOutcome,
    IdentityStagePreEffectMemberErrorParams, IdentityStagePreEffectRefusalDetail,
    IdentityStagePreEffectRefusalParams, IdentityStageRecoveryAction, IdentityStageRefusalDetail,
    IdentityStageSettledOrInFlightRefusalDetail, IdentityStageSettledOrInFlightRefusalParams,
    IdentityStageUnconsumedInputForm, UnknownIdentityStageErrorIdentifierParams,
};

impl IdentityStageErrorIdentifierError {
    /// Infallibly constructs [`IdentityStageErrorIdentifierError`] from [`UnknownIdentityStageErrorIdentifierParams`].
    #[must_use]
    pub fn from_unknown_name(params: UnknownIdentityStageErrorIdentifierParams) -> Self {
        Self {
            domain: params.domain,
            unrecognized_name: params.unrecognized_name,
        }
    }

    /// Returns the closed [`IdentityStageErrorDomain`] that rejected the spelling.
    #[must_use]
    pub const fn domain(&self) -> IdentityStageErrorDomain {
        self.domain
    }

    /// Borrows the unrecognized boundary text spelling.
    #[must_use]
    pub fn unrecognized_name(&self) -> &str {
        &self.unrecognized_name
    }
}

impl IdentityStageError {
    /// Infallibly constructs a pre-effect family-level refusal error retaining moved unconsumed single-use inputs.
    #[must_use]
    pub fn pre_effect_refusal(params: IdentityStagePreEffectRefusalParams) -> Self {
        let (disposition, failed_capability, recovery_action, detail) = match params.detail {
            IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation,
                expected_slot,
            } => (
                IdentityStageDisposition::ValueRefusal,
                IdentityStageFailedCapability::from_operation_kind(operation),
                IdentityStageRecoveryAction::FixPlanOrReceiptForm,
                IdentityStageRefusalDetail::ReceiptFormRefusal {
                    operation,
                    expected_slot,
                },
            ),
            IdentityStagePreEffectRefusalDetail::UnselectedIdentifier { identifier } => (
                IdentityStageDisposition::ValueRefusal,
                IdentityStageFailedCapability::StageDispatch,
                IdentityStageRecoveryAction::FixPlanOrReceiptForm,
                IdentityStageRefusalDetail::UnselectedIdentifier { identifier },
            ),
            IdentityStagePreEffectRefusalDetail::KeyPayloadMismatch => (
                IdentityStageDisposition::ValueRefusal,
                IdentityStageFailedCapability::IdempotencyCustody,
                IdentityStageRecoveryAction::FixPlanOrReceiptForm,
                IdentityStageRefusalDetail::KeyPayloadMismatch,
            ),
            IdentityStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody => (
                IdentityStageDisposition::PreEffectFailure,
                IdentityStageFailedCapability::IdempotencyCustody,
                IdentityStageRecoveryAction::ReconcileInFlightStage,
                IdentityStageRefusalDetail::LiveLeaseConflict,
            ),
        };
        Self {
            disposition,
            failed_capability,
            recovery_action,
            cause: IdentityStageErrorCause::RefusalDetail(Box::new(detail)),
            unconsumed_inputs: params.unconsumed_inputs,
        }
    }

    /// Infallibly constructs a settled or in-flight family-level refusal error fixing `unconsumed_inputs` to [`IdentityStageUnconsumedInputs::None`].
    #[must_use]
    pub fn settled_or_in_flight_refusal(
        params: IdentityStageSettledOrInFlightRefusalParams,
    ) -> Self {
        let (disposition, recovery_action, detail) = match params.detail {
            IdentityStageSettledOrInFlightRefusalDetail::ReplayedFailure { outcome } => (
                IdentityStageDisposition::SettledPostEffectFailure,
                IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan,
                IdentityStageRefusalDetail::ReplayedFailure { outcome },
            ),
            IdentityStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput => (
                IdentityStageDisposition::SettledPostEffectFailure,
                IdentityStageRecoveryAction::UseExistingSettledOutput,
                IdentityStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
            IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight => (
                IdentityStageDisposition::AmbiguousInFlightFailure,
                IdentityStageRecoveryAction::ReconcileInFlightStage,
                IdentityStageRefusalDetail::LiveLeaseConflict,
            ),
        };
        Self {
            disposition,
            failed_capability: params.failed_capability,
            recovery_action,
            cause: IdentityStageErrorCause::RefusalDetail(Box::new(detail)),
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        }
    }

    /// Infallibly constructs a pre-effect error wrapping an opaque concrete member error alongside moved unconsumed single-use inputs.
    #[must_use]
    pub fn from_pre_effect_member_source(params: IdentityStagePreEffectMemberErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action.into_recovery_action(),
            cause: IdentityStageErrorCause::MemberSource(params.member_source),
            unconsumed_inputs: params.unconsumed_inputs,
        }
    }

    /// Infallibly constructs a post-effect error wrapping an opaque concrete member error and fixing `unconsumed_inputs` to [`IdentityStageUnconsumedInputs::None`].
    #[must_use]
    pub fn from_post_effect_member_source(
        params: IdentityStagePostEffectMemberErrorParams,
    ) -> Self {
        let (disposition, recovery_action) = match params.outcome {
            IdentityStagePostEffectMemberOutcome::SettledPostEffect { recovery_action } => (
                IdentityStageDisposition::SettledPostEffectFailure,
                recovery_action.into_recovery_action(),
            ),
            IdentityStagePostEffectMemberOutcome::AmbiguousInFlight => (
                IdentityStageDisposition::AmbiguousInFlightFailure,
                IdentityStageRecoveryAction::ReconcileInFlightStage,
            ),
        };
        Self {
            disposition,
            failed_capability: params.failed_capability,
            recovery_action,
            cause: IdentityStageErrorCause::MemberSource(params.member_source),
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        }
    }

    /// Returns the concrete-independent [`IdentityStageDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> IdentityStageDisposition {
        self.disposition
    }

    /// Returns the closed concrete-independent [`IdentityStageFailedCapability`].
    #[must_use]
    pub const fn failed_capability(&self) -> IdentityStageFailedCapability {
        self.failed_capability
    }

    /// Returns the closed safe [`IdentityStageRecoveryAction`].
    #[must_use]
    pub const fn recovery_action(&self) -> IdentityStageRecoveryAction {
        self.recovery_action
    }

    /// Borrows the family-level [`IdentityStageRefusalDetail`] when `self` carries a refusal detail, or `None` for an opaque member source.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&IdentityStageRefusalDetail> {
        match &self.cause {
            IdentityStageErrorCause::RefusalDetail(detail) => Some(detail.as_ref()),
            IdentityStageErrorCause::MemberSource(_) => None,
        }
    }

    /// Returns `true` when `self` carries an opaque concrete or adapter member error source.
    #[must_use]
    pub const fn has_member_source(&self) -> bool {
        match &self.cause {
            IdentityStageErrorCause::RefusalDetail(_) => false,
            IdentityStageErrorCause::MemberSource(_) => true,
        }
    }

    /// Downcasts the carried opaque member source by shared reference via [`Error::source`].
    #[must_use]
    pub fn downcast_member_source_ref<E: Error + 'static>(&self) -> Option<&E> {
        Error::source(self).and_then(<dyn Error + 'static>::downcast_ref::<E>)
    }

    /// Returns the secret-free closed [`IdentityStageUnconsumedInputForm`] summary of carried unconsumed inputs.
    #[must_use]
    pub fn unconsumed_input_form(&self) -> IdentityStageUnconsumedInputForm {
        IdentityStageUnconsumedInputForm::from_unconsumed_inputs(&self.unconsumed_inputs)
    }

    /// Returns `true` when `self` carries at least one unconsumed single-use input wrapper.
    #[must_use]
    pub fn has_unconsumed_inputs(&self) -> bool {
        !self.unconsumed_input_form().is_empty()
    }

    /// Consumes `self` and returns any carried unconsumed [`IdentityStageUnconsumedInputs`] intact by move.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> IdentityStageUnconsumedInputs {
        self.unconsumed_inputs
    }
}
