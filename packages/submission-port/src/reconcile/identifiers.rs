//! Closed reconciliation identifier `ALL`, `name`, `Display`, `is_terminal_settlement`, and `try_from_name`/`TryFrom<&str>` implementations, plus [`SubmissionReconcileOutcome`] projections for [`super`].

use std::fmt::{Display, Formatter};

use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use super::interface::{
    SubmissionReconcileAbsencePolicy, SubmissionReconcileAbsencePolicyAdmissionReturn,
    SubmissionReconcileDomain, SubmissionReconcileDomainAdmissionReturn, SubmissionReconcileError,
    SubmissionReconcileOutcome, SubmissionReconcileOutcomeKind,
    SubmissionReconcileOutcomeKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: SubmissionReconcileDomain,
    candidate: &str,
) -> Result<T, SubmissionReconcileError> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(SubmissionReconcileError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

impl SubmissionReconcileDomain {
    /// Complete closed set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [Self::Domain, Self::AbsencePolicy, Self::OutcomeKind];

    /// Total canonical lowercase snake-case spelling for this closed domain variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::AbsencePolicy => "absence_policy",
            Self::OutcomeKind => "outcome_kind",
        }
    }

    /// Admits boundary text into [`SubmissionReconcileDomain`], failing closed on non-canonical spellings.
    pub fn try_from_name(name: &str) -> SubmissionReconcileDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }
}

impl Display for SubmissionReconcileDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SubmissionReconcileDomain {
    type Error = SubmissionReconcileError;

    fn try_from(value: &str) -> SubmissionReconcileDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SubmissionReconcileAbsencePolicy {
    /// Complete closed set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [
        Self::RerunUnderDeduplicationKey,
        Self::SettleNoEffectObserved,
    ];

    /// Total canonical lowercase snake-case spelling for this closed absence policy variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RerunUnderDeduplicationKey => "rerun_under_deduplication_key",
            Self::SettleNoEffectObserved => "settle_no_effect_observed",
        }
    }

    /// Admits boundary text into [`SubmissionReconcileAbsencePolicy`], failing closed on non-canonical spellings.
    pub fn try_from_name(name: &str) -> SubmissionReconcileAbsencePolicyAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SubmissionReconcileDomain::AbsencePolicy,
            name,
        )
    }
}

impl Display for SubmissionReconcileAbsencePolicy {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SubmissionReconcileAbsencePolicy {
    type Error = SubmissionReconcileError;

    fn try_from(value: &str) -> SubmissionReconcileAbsencePolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SubmissionReconcileOutcomeKind {
    /// Complete closed set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::AlreadySettledReceipt,
        Self::AlreadySettledObservedRefusal,
        Self::SettledFromQueryReceipt,
        Self::SettledAfterRerun,
        Self::SettledObservedRefusal,
        Self::StillPendingOnChain,
    ];

    /// Total canonical lowercase snake-case spelling for this closed outcome kind variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AlreadySettledReceipt => "already_settled_receipt",
            Self::AlreadySettledObservedRefusal => "already_settled_observed_refusal",
            Self::SettledFromQueryReceipt => "settled_from_query_receipt",
            Self::SettledAfterRerun => "settled_after_rerun",
            Self::SettledObservedRefusal => "settled_observed_refusal",
            Self::StillPendingOnChain => "still_pending_on_chain",
        }
    }

    /// Returns `false` solely for [`Self::StillPendingOnChain`] and `true` for every terminal settlement arm.
    #[must_use]
    pub const fn is_terminal_settlement(self) -> bool {
        match self {
            Self::AlreadySettledReceipt
            | Self::AlreadySettledObservedRefusal
            | Self::SettledFromQueryReceipt
            | Self::SettledAfterRerun
            | Self::SettledObservedRefusal => true,
            Self::StillPendingOnChain => false,
        }
    }

    /// Admits boundary text into [`SubmissionReconcileOutcomeKind`], failing closed on non-canonical spellings.
    pub fn try_from_name(name: &str) -> SubmissionReconcileOutcomeKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SubmissionReconcileDomain::OutcomeKind,
            name,
        )
    }
}

impl Display for SubmissionReconcileOutcomeKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SubmissionReconcileOutcomeKind {
    type Error = SubmissionReconcileError;

    fn try_from(value: &str) -> SubmissionReconcileOutcomeKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SubmissionReconcileOutcome {
    /// Projects the closed [`SubmissionReconcileOutcomeKind`] corresponding to this outcome arm.
    #[must_use]
    pub const fn outcome_kind(&self) -> SubmissionReconcileOutcomeKind {
        match self {
            Self::AlreadySettledReceipt(_) => SubmissionReconcileOutcomeKind::AlreadySettledReceipt,
            Self::AlreadySettledObservedRefusal(_) => {
                SubmissionReconcileOutcomeKind::AlreadySettledObservedRefusal
            }
            Self::SettledFromQueryReceipt(_) => {
                SubmissionReconcileOutcomeKind::SettledFromQueryReceipt
            }
            Self::SettledAfterRerun(_) => SubmissionReconcileOutcomeKind::SettledAfterRerun,
            Self::SettledObservedRefusal(_) => {
                SubmissionReconcileOutcomeKind::SettledObservedRefusal
            }
            Self::StillPendingOnChain(_) => SubmissionReconcileOutcomeKind::StillPendingOnChain,
        }
    }

    /// Moves out any released unconsumed [`SignedIntentProduct`] solely on [`Self::SettledObservedRefusal`] without cloning.
    #[must_use]
    pub fn into_released_signed_intent(self) -> Option<SignedIntentProduct> {
        match self {
            Self::SettledObservedRefusal(settled) => settled.released_unconsumed_signed_intent,
            Self::AlreadySettledReceipt(_)
            | Self::AlreadySettledObservedRefusal(_)
            | Self::SettledFromQueryReceipt(_)
            | Self::SettledAfterRerun(_)
            | Self::StillPendingOnChain(_) => None,
        }
    }
}
