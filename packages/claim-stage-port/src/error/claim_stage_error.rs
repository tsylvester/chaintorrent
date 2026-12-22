//! Infallible typed constructors, inspection accessors, opaque-source downcasting, and consuming single-use recovery for [`ClaimStageError`].

use std::error::Error;

use super::interface_error::{
    ClaimStageError, ClaimStageErrorCause, ClaimStagePostEffectMemberErrorParams,
    ClaimStagePreEffectMemberErrorParams, ClaimStagePreEffectRefusalParams,
    ClaimStageSettledOrInFlightRefusalParams,
};
use super::interface_identifiers::{
    ClaimStageDisposition, ClaimStageFailedCapability, ClaimStagePostEffectMemberOutcome,
    ClaimStagePreEffectRefusalDetail, ClaimStageRecoveryAction, ClaimStageRefusalDetail,
    ClaimStageSettledOrInFlightRefusalDetail,
};
use super::interface_inputs::{ClaimStageUnconsumedInputForm, ClaimStageUnconsumedInputs};

impl ClaimStageError {
    /// Infallibly constructs a pre-effect family-level refusal retaining `params.unconsumed_inputs` by move while fixing consistent disposition, capability, and safe recovery action.
    #[must_use]
    pub fn pre_effect_refusal(params: ClaimStagePreEffectRefusalParams) -> Self {
        let (disposition, failed_capability, recovery_action, detail) = match params.detail {
            ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation,
                expected_slot,
            } => (
                ClaimStageDisposition::ValueRefusal,
                ClaimStageFailedCapability::from_operation(operation),
                ClaimStageRecoveryAction::FixPlanOrReceiptForm,
                ClaimStageRefusalDetail::ReceiptFormRefusal {
                    operation,
                    expected_slot,
                },
            ),
            ClaimStagePreEffectRefusalDetail::UnselectedIdentifier { identifier } => (
                ClaimStageDisposition::ValueRefusal,
                ClaimStageFailedCapability::StageDispatch,
                ClaimStageRecoveryAction::FixPlanOrReceiptForm,
                ClaimStageRefusalDetail::UnselectedIdentifier { identifier },
            ),
            ClaimStagePreEffectRefusalDetail::KeyPayloadMismatch => (
                ClaimStageDisposition::ValueRefusal,
                ClaimStageFailedCapability::IdempotencyCustody,
                ClaimStageRecoveryAction::FixPlanOrReceiptForm,
                ClaimStageRefusalDetail::KeyPayloadMismatch,
            ),
            ClaimStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody => (
                ClaimStageDisposition::PreEffectFailure,
                ClaimStageFailedCapability::IdempotencyCustody,
                ClaimStageRecoveryAction::ReconcileInFlightClaim,
                ClaimStageRefusalDetail::LiveLeaseConflict,
            ),
        };
        Self {
            disposition,
            failed_capability,
            recovery_action,
            cause: ClaimStageErrorCause::RefusalDetail(detail),
            unconsumed_inputs: params.unconsumed_inputs,
        }
    }

    /// Infallibly constructs a settled or in-flight family-level refusal fixing `ClaimStageUnconsumedInputs::None`.
    #[must_use]
    pub fn settled_or_in_flight_refusal(params: ClaimStageSettledOrInFlightRefusalParams) -> Self {
        let (disposition, recovery_action, detail) = match params.detail {
            ClaimStageSettledOrInFlightRefusalDetail::ReplayedFailure { outcome } => (
                ClaimStageDisposition::SettledPostEffectFailure,
                ClaimStageRecoveryAction::InspectSettledOutcomeAndReplan,
                ClaimStageRefusalDetail::ReplayedFailure { outcome },
            ),
            ClaimStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput => (
                ClaimStageDisposition::SettledPostEffectFailure,
                ClaimStageRecoveryAction::UseExistingSettledOutput,
                ClaimStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
            ClaimStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight => (
                ClaimStageDisposition::AmbiguousInFlightFailure,
                ClaimStageRecoveryAction::ReconcileInFlightClaim,
                ClaimStageRefusalDetail::LiveLeaseConflict,
            ),
        };
        Self {
            disposition,
            failed_capability: params.failed_capability,
            recovery_action,
            cause: ClaimStageErrorCause::RefusalDetail(detail),
            unconsumed_inputs: ClaimStageUnconsumedInputs::None,
        }
    }

    /// Infallibly constructs a pre-effect member-source error widening disposition and recovery action while preserving `params.member_source` and moved `params.unconsumed_inputs`.
    #[must_use]
    pub fn from_pre_effect_member_source(params: ClaimStagePreEffectMemberErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action.into_recovery_action(),
            cause: ClaimStageErrorCause::MemberSource(params.member_source),
            unconsumed_inputs: params.unconsumed_inputs,
        }
    }

    /// Infallibly constructs a post-effect or ambiguous in-flight member-source error preserving `params.member_source` unchanged and fixing `ClaimStageUnconsumedInputs::None`.
    #[must_use]
    pub fn from_post_effect_member_source(params: ClaimStagePostEffectMemberErrorParams) -> Self {
        let (disposition, recovery_action) = match params.outcome {
            ClaimStagePostEffectMemberOutcome::SettledPostEffect { recovery_action } => (
                ClaimStageDisposition::SettledPostEffectFailure,
                recovery_action.into_recovery_action(),
            ),
            ClaimStagePostEffectMemberOutcome::AmbiguousInFlight => (
                ClaimStageDisposition::AmbiguousInFlightFailure,
                ClaimStageRecoveryAction::ReconcileInFlightClaim,
            ),
        };
        Self {
            disposition,
            failed_capability: params.failed_capability,
            recovery_action,
            cause: ClaimStageErrorCause::MemberSource(params.member_source),
            unconsumed_inputs: ClaimStageUnconsumedInputs::None,
        }
    }

    /// Returns this error's closed concrete-independent [`ClaimStageDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> ClaimStageDisposition {
        self.disposition
    }

    /// Returns this error's closed concrete-independent [`ClaimStageFailedCapability`].
    #[must_use]
    pub const fn failed_capability(&self) -> ClaimStageFailedCapability {
        self.failed_capability
    }

    /// Returns this error's closed secret-free safe [`ClaimStageRecoveryAction`].
    #[must_use]
    pub const fn recovery_action(&self) -> ClaimStageRecoveryAction {
        self.recovery_action
    }

    /// Borrows the closed family-level [`ClaimStageRefusalDetail`] when this error carries a refusal detail rather than an opaque member source.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&ClaimStageRefusalDetail> {
        match &self.cause {
            ClaimStageErrorCause::RefusalDetail(detail) => Some(detail),
            ClaimStageErrorCause::MemberSource(_) => None,
        }
    }

    /// Returns `true` when this error carries an opaque concrete member error recoverable via [`Error::source`] and [`Self::downcast_member_source_ref`].
    #[must_use]
    pub const fn has_member_source(&self) -> bool {
        match &self.cause {
            ClaimStageErrorCause::RefusalDetail(_) => false,
            ClaimStageErrorCause::MemberSource(_) => true,
        }
    }

    /// Downcasts the opaque member error source by shared reference via standard [`Error::source`] without cloning or altering the member error.
    #[must_use]
    pub fn downcast_member_source_ref<E: Error + 'static>(&self) -> Option<&E> {
        Error::source(self).and_then(<dyn Error + 'static>::downcast_ref::<E>)
    }

    /// Projects the closed form-descriptor summary of any carried unconsumed single-use inputs without reading secret or single-use payload bytes.
    #[must_use]
    pub fn unconsumed_input_form(&self) -> ClaimStageUnconsumedInputForm {
        ClaimStageUnconsumedInputForm::from_unconsumed_inputs(&self.unconsumed_inputs)
    }

    /// Returns `true` when this error holds unconsumed single-use inputs recoverable via [`Self::into_unconsumed_inputs`].
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        !self.unconsumed_inputs.is_empty()
    }

    /// Consumes `self` by value and moves out any unconsumed single-use inputs intact without copying or zeroizing them.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs {
        self.unconsumed_inputs
    }
}
