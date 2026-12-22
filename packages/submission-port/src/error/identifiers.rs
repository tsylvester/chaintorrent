//! Canonical `ALL` tables, snake-case `name()` / `Display`, boundary `try_from_name` / `TryFrom<&str>`, and disposition policy predicates for the four boundary identifier enums of [`super`].

use std::fmt::{Display, Formatter};

use super::interface::{
    SubmissionDisposition, SubmissionDispositionAdmissionReturn, SubmissionErrorCauseKind,
    SubmissionErrorCauseKindAdmissionReturn, SubmissionErrorConstructionReason,
    SubmissionErrorDomain, SubmissionErrorDomainAdmissionReturn, SubmissionRecoveryAction,
    SubmissionRecoveryActionAdmissionReturn,
};

impl SubmissionErrorDomain {
    /// All closed [`SubmissionErrorDomain`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::Disposition,
        Self::CauseKind,
        Self::RecoveryAction,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this error domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::CauseKind => "cause_kind",
            Self::RecoveryAction => "recovery_action",
        }
    }

    /// Admits exact canonical boundary text into [`SubmissionErrorDomain`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> SubmissionErrorDomainAdmissionReturn {
        match name {
            "domain" => Ok(Self::Domain),
            "disposition" => Ok(Self::Disposition),
            "cause_kind" => Ok(Self::CauseKind),
            "recovery_action" => Ok(Self::RecoveryAction),
            _ => Err(SubmissionErrorConstructionReason::UnknownIdentifierName {
                domain: Self::Domain,
                unrecognized_name: name.to_owned(),
            }),
        }
    }
}

impl Display for SubmissionErrorDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SubmissionErrorDomain {
    type Error = SubmissionErrorConstructionReason;

    fn try_from(value: &str) -> SubmissionErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SubmissionDisposition {
    /// All closed [`SubmissionDisposition`] variants in strictly ascending derived `Ord` order.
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

    /// Returns `true` for pre-effect dispositions (`ValueRefusal`, `PreEffectFailure`) that permit returning an unconsumed single-use `SignedIntentProduct`.
    #[must_use]
    pub const fn permits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Returns `true` solely for [`Self::AmbiguousInFlightFailure`] requiring chain-state reconciliation before retry.
    #[must_use]
    pub const fn requires_reconciliation(self) -> bool {
        match self {
            Self::AmbiguousInFlightFailure => true,
            Self::ValueRefusal | Self::PreEffectFailure | Self::SettledPostEffectFailure => false,
        }
    }

    /// Admits exact canonical boundary text into [`SubmissionDisposition`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> SubmissionDispositionAdmissionReturn {
        match name {
            "value_refusal" => Ok(Self::ValueRefusal),
            "pre_effect_failure" => Ok(Self::PreEffectFailure),
            "settled_post_effect_failure" => Ok(Self::SettledPostEffectFailure),
            "ambiguous_in_flight_failure" => Ok(Self::AmbiguousInFlightFailure),
            _ => Err(SubmissionErrorConstructionReason::UnknownIdentifierName {
                domain: SubmissionErrorDomain::Disposition,
                unrecognized_name: name.to_owned(),
            }),
        }
    }
}

impl Display for SubmissionDisposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SubmissionDisposition {
    type Error = SubmissionErrorConstructionReason;

    fn try_from(value: &str) -> SubmissionDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SubmissionErrorCauseKind {
    /// All closed [`SubmissionErrorCauseKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Returns the total canonical lowercase snake-case spelling for this error cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }

    /// Admits exact canonical boundary text into [`SubmissionErrorCauseKind`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> SubmissionErrorCauseKindAdmissionReturn {
        match name {
            "member_source" => Ok(Self::MemberSource),
            "refusal_detail" => Ok(Self::RefusalDetail),
            _ => Err(SubmissionErrorConstructionReason::UnknownIdentifierName {
                domain: SubmissionErrorDomain::CauseKind,
                unrecognized_name: name.to_owned(),
            }),
        }
    }
}

impl Display for SubmissionErrorCauseKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SubmissionErrorCauseKind {
    type Error = SubmissionErrorConstructionReason;

    fn try_from(value: &str) -> SubmissionErrorCauseKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SubmissionRecoveryAction {
    /// All closed [`SubmissionRecoveryAction`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::CorrectInputAndRetry,
        Self::FundSelfFundedRoute,
        Self::QueueUntilSponsorshipReturns,
        Self::ReconcileInFlightSubmission,
        Self::UseFreshIdempotencyKey,
        Self::AwaitActiveLeaseResolution,
        Self::InspectObservedSettlement,
        Self::InspectMemberDiagnostics,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this actionable `XA-04` recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CorrectInputAndRetry => "correct_input_and_retry",
            Self::FundSelfFundedRoute => "fund_self_funded_route",
            Self::QueueUntilSponsorshipReturns => "queue_until_sponsorship_returns",
            Self::ReconcileInFlightSubmission => "reconcile_in_flight_submission",
            Self::UseFreshIdempotencyKey => "use_fresh_idempotency_key",
            Self::AwaitActiveLeaseResolution => "await_active_lease_resolution",
            Self::InspectObservedSettlement => "inspect_observed_settlement",
            Self::InspectMemberDiagnostics => "inspect_member_diagnostics",
        }
    }

    /// Returns `true` when this `XA-04` recovery action is valid for `disposition`.
    #[must_use]
    pub const fn admits_disposition(self, disposition: SubmissionDisposition) -> bool {
        match self {
            Self::CorrectInputAndRetry
            | Self::FundSelfFundedRoute
            | Self::QueueUntilSponsorshipReturns => match disposition {
                SubmissionDisposition::ValueRefusal | SubmissionDisposition::PreEffectFailure => {
                    true
                }
                SubmissionDisposition::SettledPostEffectFailure
                | SubmissionDisposition::AmbiguousInFlightFailure => false,
            },
            Self::ReconcileInFlightSubmission => match disposition {
                SubmissionDisposition::AmbiguousInFlightFailure => true,
                SubmissionDisposition::ValueRefusal
                | SubmissionDisposition::PreEffectFailure
                | SubmissionDisposition::SettledPostEffectFailure => false,
            },
            Self::UseFreshIdempotencyKey => match disposition {
                SubmissionDisposition::ValueRefusal
                | SubmissionDisposition::PreEffectFailure
                | SubmissionDisposition::SettledPostEffectFailure => true,
                SubmissionDisposition::AmbiguousInFlightFailure => false,
            },
            Self::AwaitActiveLeaseResolution => match disposition {
                SubmissionDisposition::PreEffectFailure
                | SubmissionDisposition::AmbiguousInFlightFailure => true,
                SubmissionDisposition::ValueRefusal
                | SubmissionDisposition::SettledPostEffectFailure => false,
            },
            Self::InspectObservedSettlement => match disposition {
                SubmissionDisposition::SettledPostEffectFailure => true,
                SubmissionDisposition::ValueRefusal
                | SubmissionDisposition::PreEffectFailure
                | SubmissionDisposition::AmbiguousInFlightFailure => false,
            },
            Self::InspectMemberDiagnostics => match disposition {
                SubmissionDisposition::ValueRefusal
                | SubmissionDisposition::PreEffectFailure
                | SubmissionDisposition::SettledPostEffectFailure
                | SubmissionDisposition::AmbiguousInFlightFailure => true,
            },
        }
    }

    /// Admits exact canonical boundary text into [`SubmissionRecoveryAction`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> SubmissionRecoveryActionAdmissionReturn {
        match name {
            "correct_input_and_retry" => Ok(Self::CorrectInputAndRetry),
            "fund_self_funded_route" => Ok(Self::FundSelfFundedRoute),
            "queue_until_sponsorship_returns" => Ok(Self::QueueUntilSponsorshipReturns),
            "reconcile_in_flight_submission" => Ok(Self::ReconcileInFlightSubmission),
            "use_fresh_idempotency_key" => Ok(Self::UseFreshIdempotencyKey),
            "await_active_lease_resolution" => Ok(Self::AwaitActiveLeaseResolution),
            "inspect_observed_settlement" => Ok(Self::InspectObservedSettlement),
            "inspect_member_diagnostics" => Ok(Self::InspectMemberDiagnostics),
            _ => Err(SubmissionErrorConstructionReason::UnknownIdentifierName {
                domain: SubmissionErrorDomain::RecoveryAction,
                unrecognized_name: name.to_owned(),
            }),
        }
    }
}

impl Display for SubmissionRecoveryAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SubmissionRecoveryAction {
    type Error = SubmissionErrorConstructionReason;

    fn try_from(value: &str) -> SubmissionRecoveryActionAdmissionReturn {
        Self::try_from_name(value)
    }
}
