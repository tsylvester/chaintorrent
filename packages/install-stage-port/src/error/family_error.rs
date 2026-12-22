//! Uniquely owned [`InstallStageError`] constructors, accessors, opaque member-source downcasting, deterministic safe recovery action mapping, by-value single-use recovery, outer equality, and `std::error::Error` implementation for [`super`].

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{InstallCheckpointKind, InstallOperationKind, InstallStageInputSlot};

use super::interface::{
    InstallStageContextParams, InstallStageDisposition, InstallStageError, InstallStageErrorCause,
    InstallStageMemberRecoveryErrorParams, InstallStagePostEffectMemberErrorParams,
    InstallStagePreEffectRefusalParams, InstallStageReceiptFormRefusalParams,
    InstallStageRecoveryAction, InstallStageRefusalDetail, InstallStageReplayedFailureParams,
    InstallStageUnselectedIdentifierParams, UnconsumedInstallStageInputs,
};

impl InstallStageError {
    /// Constructs a `ValueRefusal` error wrapping an opaque concrete member error and returning unconsumed single-use onboarding inputs by move (`SI-01`..`SI-20`, `IC-01`..`IC-08`, `XA-04`).
    #[must_use]
    pub fn value_refusal_member(params: InstallStageMemberRecoveryErrorParams) -> Self {
        Self {
            disposition: InstallStageDisposition::ValueRefusal,
            operation: params.operation,
            checkpoint: params.checkpoint,
            cause: InstallStageErrorCause::MemberSource(params.member_source),
            unconsumed_inputs: params.unconsumed_inputs,
        }
    }

    /// Constructs a `PreEffectFailure` error wrapping an opaque concrete member error and returning unconsumed single-use onboarding inputs by move.
    #[must_use]
    pub fn pre_effect_member(params: InstallStageMemberRecoveryErrorParams) -> Self {
        Self {
            disposition: InstallStageDisposition::PreEffectFailure,
            operation: params.operation,
            checkpoint: params.checkpoint,
            cause: InstallStageErrorCause::MemberSource(params.member_source),
            unconsumed_inputs: params.unconsumed_inputs,
        }
    }

    /// Constructs a `SettledPostEffectFailure` error wrapping an opaque concrete member error with guaranteed-empty unconsumed inputs.
    #[must_use]
    pub fn settled_post_effect_member(params: InstallStagePostEffectMemberErrorParams) -> Self {
        Self {
            disposition: InstallStageDisposition::SettledPostEffectFailure,
            operation: params.operation,
            checkpoint: params.checkpoint,
            cause: InstallStageErrorCause::MemberSource(params.member_source),
            unconsumed_inputs: UnconsumedInstallStageInputs::empty(),
        }
    }

    /// Constructs an `AmbiguousInFlightFailure` error wrapping an opaque concrete member error with guaranteed-empty unconsumed inputs (`SI-15`, `IC-07`).
    #[must_use]
    pub fn ambiguous_in_flight_member(params: InstallStagePostEffectMemberErrorParams) -> Self {
        Self {
            disposition: InstallStageDisposition::AmbiguousInFlightFailure,
            operation: params.operation,
            checkpoint: params.checkpoint,
            cause: InstallStageErrorCause::MemberSource(params.member_source),
            unconsumed_inputs: UnconsumedInstallStageInputs::empty(),
        }
    }

    /// Constructs a `ValueRefusal` error for receipt form refusal prior to decode, returning unconsumed single-use inputs by move (`IC-05`, `SI-10`).
    #[must_use]
    pub fn receipt_form_refusal(params: InstallStageReceiptFormRefusalParams) -> Self {
        Self {
            disposition: InstallStageDisposition::ValueRefusal,
            operation: params.operation,
            checkpoint: params.checkpoint,
            cause: InstallStageErrorCause::RefusalDetail(
                InstallStageRefusalDetail::ReceiptFormRefusal {
                    expected_slot: params.expected_slot,
                },
            ),
            unconsumed_inputs: params.unconsumed_inputs,
        }
    }

    /// Constructs a `ValueRefusal` error for an unselected family member identifier, returning unconsumed single-use inputs by move (`IC-01`, `IC-05`).
    #[must_use]
    pub fn unselected_identifier(params: InstallStageUnselectedIdentifierParams) -> Self {
        Self {
            disposition: InstallStageDisposition::ValueRefusal,
            operation: params.operation,
            checkpoint: params.checkpoint,
            cause: InstallStageErrorCause::RefusalDetail(
                InstallStageRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                },
            ),
            unconsumed_inputs: params.unconsumed_inputs,
        }
    }

    /// Constructs a `ValueRefusal` error when a `StageIdempotencyKey` is reused with a divergent `InputFingerprint`, returning unconsumed single-use inputs by move (`SI-14`, `SI-15`, `IC-07`).
    #[must_use]
    pub fn key_payload_mismatch(params: InstallStagePreEffectRefusalParams) -> Self {
        Self {
            disposition: InstallStageDisposition::ValueRefusal,
            operation: params.operation,
            checkpoint: params.checkpoint,
            cause: InstallStageErrorCause::RefusalDetail(
                InstallStageRefusalDetail::KeyPayloadMismatch,
            ),
            unconsumed_inputs: params.unconsumed_inputs,
        }
    }

    /// Constructs a `PreEffectFailure` error for an active-lease conflict before taking custody of single-use inputs, returning all unconsumed inputs intact by move (`SI-15`, `IC-07`).
    #[must_use]
    pub fn live_lease_conflict_pre_effect(params: InstallStagePreEffectRefusalParams) -> Self {
        Self {
            disposition: InstallStageDisposition::PreEffectFailure,
            operation: params.operation,
            checkpoint: params.checkpoint,
            cause: InstallStageErrorCause::RefusalDetail(
                InstallStageRefusalDetail::LiveLeaseConflict,
            ),
            unconsumed_inputs: params.unconsumed_inputs,
        }
    }

    /// Constructs an `AmbiguousInFlightFailure` error for an active-lease conflict during key-only resumption or reconciliation with empty unconsumed inputs (`SI-15`, `IC-07`).
    #[must_use]
    pub const fn live_lease_conflict_in_flight(params: InstallStageContextParams) -> Self {
        Self {
            disposition: InstallStageDisposition::AmbiguousInFlightFailure,
            operation: params.operation,
            checkpoint: params.checkpoint,
            cause: InstallStageErrorCause::RefusalDetail(
                InstallStageRefusalDetail::LiveLeaseConflict,
            ),
            unconsumed_inputs: UnconsumedInstallStageInputs::empty(),
        }
    }

    /// Constructs a `SettledPostEffectFailure` error replaying a data-only `ObservedSettlementOutcome` record with guaranteed-empty unconsumed inputs (`SI-14`, `SI-15`, `IC-07`).
    #[must_use]
    pub fn replayed_failure(params: InstallStageReplayedFailureParams) -> Self {
        Self {
            disposition: InstallStageDisposition::SettledPostEffectFailure,
            operation: params.operation,
            checkpoint: params.checkpoint,
            cause: InstallStageErrorCause::RefusalDetail(
                InstallStageRefusalDetail::ReplayedFailure {
                    outcome: params.outcome,
                },
            ),
            unconsumed_inputs: UnconsumedInstallStageInputs::empty(),
        }
    }

    /// Constructs a `SettledPostEffectFailure` error when a committed single-use output is claimed more than once under the same key (`SI-14`, `SI-15`, `IC-07`).
    #[must_use]
    pub const fn already_claimed_single_use_output(params: InstallStageContextParams) -> Self {
        Self {
            disposition: InstallStageDisposition::SettledPostEffectFailure,
            operation: params.operation,
            checkpoint: params.checkpoint,
            cause: InstallStageErrorCause::RefusalDetail(
                InstallStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
            unconsumed_inputs: UnconsumedInstallStageInputs::empty(),
        }
    }

    /// Returns the concrete-independent failure disposition.
    #[must_use]
    pub const fn disposition(&self) -> InstallStageDisposition {
        self.disposition
    }

    /// Returns the optional installation lifecycle operation during which this error arose.
    #[must_use]
    pub const fn operation(&self) -> Option<InstallOperationKind> {
        self.operation
    }

    /// Returns the optional durable recovery checkpoint reached when this error arose.
    #[must_use]
    pub const fn checkpoint(&self) -> Option<InstallCheckpointKind> {
        self.checkpoint
    }

    /// Borrows the closed family-level refusal detail when present, or returns `None` when backed by an opaque member source.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&InstallStageRefusalDetail> {
        match &self.cause {
            InstallStageErrorCause::RefusalDetail(detail) => Some(detail),
            InstallStageErrorCause::MemberSource(_) => None,
        }
    }

    /// Borrows the uniquely owned opaque concrete member source without altering or cloning it, or returns `None` for family-level refusals.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.cause {
            InstallStageErrorCause::MemberSource(source) => Some(source.as_ref()),
            InstallStageErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Attempts to recover the concrete member error by reference via standard error-trait downcasting.
    #[must_use]
    pub fn downcast_member_source_ref<E: Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            InstallStageErrorCause::MemberSource(source) => source.downcast_ref::<E>(),
            InstallStageErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Returns the deterministic concrete-independent safe recovery action (`XA-04`).
    #[must_use]
    pub const fn safe_recovery_action(&self) -> InstallStageRecoveryAction {
        match &self.cause {
            InstallStageErrorCause::RefusalDetail(detail) => match detail {
                InstallStageRefusalDetail::ReceiptFormRefusal { .. }
                | InstallStageRefusalDetail::UnselectedIdentifier { .. }
                | InstallStageRefusalDetail::KeyPayloadMismatch => {
                    InstallStageRecoveryAction::CorrectPlanOrInputs
                }
                InstallStageRefusalDetail::LiveLeaseConflict => {
                    InstallStageRecoveryAction::WaitOrReconcileActiveLease
                }
                InstallStageRefusalDetail::ReplayedFailure { .. } => {
                    InstallStageRecoveryAction::InspectSettledOutcomeOrCompensate
                }
                InstallStageRefusalDetail::AlreadyClaimedSingleUseOutput => {
                    InstallStageRecoveryAction::InspectPriorClaimedOutput
                }
            },
            InstallStageErrorCause::MemberSource(_) => match self.disposition {
                InstallStageDisposition::ValueRefusal => {
                    InstallStageRecoveryAction::CorrectPlanOrInputs
                }
                InstallStageDisposition::PreEffectFailure => {
                    InstallStageRecoveryAction::RetryWithRecoveredInputs
                }
                InstallStageDisposition::SettledPostEffectFailure => {
                    InstallStageRecoveryAction::InspectSettledOutcomeOrCompensate
                }
                InstallStageDisposition::AmbiguousInFlightFailure => {
                    InstallStageRecoveryAction::WaitOrReconcileActiveLease
                }
            },
        }
    }

    /// Returns `true` when at least one unconsumed single-use onboarding input is carried for move recovery.
    #[must_use]
    pub fn has_unconsumed_inputs(&self) -> bool {
        !self.unconsumed_inputs.is_empty()
    }

    /// Returns the canonical map of `(InstallStageInputSlot, SingleUseFormDescriptor)` for carried unconsumed inputs without touching raw secret bytes.
    #[must_use]
    pub fn unconsumed_input_forms(
        &self,
    ) -> BTreeMap<InstallStageInputSlot, SingleUseFormDescriptor> {
        self.unconsumed_inputs.form_descriptors()
    }

    /// Consumes `self` by value and moves out owned [`UnconsumedInstallStageInputs`] (guaranteed empty on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`).
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> UnconsumedInstallStageInputs {
        self.unconsumed_inputs
    }
}

impl PartialEq for InstallStageError {
    fn eq(&self, other: &Self) -> bool {
        let causes_match = match (&self.cause, &other.cause) {
            (InstallStageErrorCause::MemberSource(_), InstallStageErrorCause::MemberSource(_)) => {
                true
            }
            (
                InstallStageErrorCause::RefusalDetail(left),
                InstallStageErrorCause::RefusalDetail(right),
            ) => left == right,
            (InstallStageErrorCause::MemberSource(_), InstallStageErrorCause::RefusalDetail(_))
            | (InstallStageErrorCause::RefusalDetail(_), InstallStageErrorCause::MemberSource(_)) => {
                false
            }
        };
        self.disposition == other.disposition
            && self.operation == other.operation
            && self.checkpoint == other.checkpoint
            && causes_match
            && self.unconsumed_input_forms() == other.unconsumed_input_forms()
    }
}

impl Eq for InstallStageError {}

impl Error for InstallStageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            InstallStageErrorCause::MemberSource(source) => Some(source.as_ref()),
            InstallStageErrorCause::RefusalDetail(_) => None,
        }
    }
}
