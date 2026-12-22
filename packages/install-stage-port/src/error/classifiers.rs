//! Closed-set `ALL` arrays, canonical lowercase snake-case spellings, single-use recovery gating, and secret-free refusal-detail `Display` implementations for [`super`].

use std::fmt::{self, Display, Formatter};

use super::interface::{
    InstallStageDisposition, InstallStageRecoveryAction, InstallStageRefusalDetail,
};

impl InstallStageDisposition {
    /// All closed [`InstallStageDisposition`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns `true` solely when move-only single-use onboarding inputs may be recovered (`ValueRefusal` and `PreEffectFailure`), and `false` once an irreversible effect has settled or remains unsettled in flight.
    #[must_use]
    pub const fn permits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl InstallStageRecoveryAction {
    /// All closed [`InstallStageRecoveryAction`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::CorrectPlanOrInputs,
        Self::RetryWithRecoveredInputs,
        Self::WaitOrReconcileActiveLease,
        Self::InspectSettledOutcomeOrCompensate,
        Self::InspectPriorClaimedOutput,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this safe recovery action (`XA-04`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CorrectPlanOrInputs => "correct_plan_or_inputs",
            Self::RetryWithRecoveredInputs => "retry_with_recovered_inputs",
            Self::WaitOrReconcileActiveLease => "wait_or_reconcile_active_lease",
            Self::InspectSettledOutcomeOrCompensate => "inspect_settled_outcome_or_compensate",
            Self::InspectPriorClaimedOutput => "inspect_prior_claimed_output",
        }
    }
}

impl InstallStageRefusalDetail {
    /// Returns the total canonical lowercase snake-case spelling for this family-level refusal detail.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal { .. } => "receipt_form_refusal",
            Self::UnselectedIdentifier { .. } => "unselected_identifier",
            Self::ReplayedFailure { .. } => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }
}

impl Display for InstallStageRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(f, "{}(expected_slot={})", self.name(), expected_slot.name())
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "{}(identifier={})", self.name(), identifier.name())
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "{}(fact_kind={}, fencing_token={})",
                self.name(),
                outcome.observation().fact_kind().name(),
                outcome.fencing_token()
            ),
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => f.write_str(self.name()),
        }
    }
}
