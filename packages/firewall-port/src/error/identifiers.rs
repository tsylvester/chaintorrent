//! Closed-set identifier tables, canonical spellings, boundary admission, disposition narrowing/widening, receipt-slot mapping, refusal-detail projections, and error-cause operations for [`super`].

use std::error::Error;

use crate::declaration::FirewallInputSlot;

use super::interface::{
    FirewallCauseKind, FirewallCauseKindAdmissionReturn, FirewallDisposition,
    FirewallDispositionAdmissionReturn, FirewallDispositionNarrowing, FirewallErrorCause,
    FirewallErrorConstructionError, FirewallErrorDomain, FirewallErrorDomainAdmissionReturn,
    FirewallMemberSourceBorrow, FirewallPostCustodyDisposition,
    FirewallPostCustodyDispositionAdmissionReturn, FirewallPreEffectDisposition,
    FirewallPreEffectDispositionAdmissionReturn, FirewallPreEffectRefusalDetail,
    FirewallReceiptSlot, FirewallReceiptSlotAdmissionReturn, FirewallRecoveryAction,
    FirewallRecoveryActionAdmissionReturn, FirewallRefusalDetail, FirewallRefusalDetailNarrowing,
    FirewallRefusalKind, FirewallRefusalKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: FirewallErrorDomain,
    candidate: &str,
) -> Result<T, FirewallErrorConstructionError> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(FirewallErrorConstructionError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

impl FirewallErrorDomain {
    /// Complete ordered array of all [`FirewallErrorDomain`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::Domain,
        Self::Disposition,
        Self::PreEffectDisposition,
        Self::PostCustodyDisposition,
        Self::CauseKind,
        Self::RefusalKind,
        Self::ReceiptSlot,
        Self::RecoveryAction,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::PreEffectDisposition => "pre_effect_disposition",
            Self::PostCustodyDisposition => "post_custody_disposition",
            Self::CauseKind => "cause_kind",
            Self::RefusalKind => "refusal_kind",
            Self::ReceiptSlot => "receipt_slot",
            Self::RecoveryAction => "recovery_action",
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`FirewallErrorDomain`].
    pub fn try_from_name(name: &str) -> FirewallErrorDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallErrorDomain::Domain, name)
    }
}

impl TryFrom<&str> for FirewallErrorDomain {
    type Error = FirewallErrorConstructionError;

    fn try_from(name: &str) -> FirewallErrorDomainAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallDisposition {
    /// Complete ordered array of all [`FirewallDisposition`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`FirewallDisposition`].
    pub fn try_from_name(name: &str) -> FirewallDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallErrorDomain::Disposition,
            name,
        )
    }

    /// Reports whether `self` admits pre-effect single-use input recovery (`true` for pre-effect dispositions, `false` after custody transfer).
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Consumes `self` into the closed pre-effect vs post-custody [`FirewallDispositionNarrowing`] partition.
    #[must_use]
    pub const fn into_narrowing(self) -> FirewallDispositionNarrowing {
        match self {
            Self::ValueRefusal => {
                FirewallDispositionNarrowing::PreEffect(FirewallPreEffectDisposition::ValueRefusal)
            }
            Self::PreEffectFailure => FirewallDispositionNarrowing::PreEffect(
                FirewallPreEffectDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => FirewallDispositionNarrowing::PostCustody(
                FirewallPostCustodyDisposition::SettledPostEffectFailure,
            ),
            Self::AmbiguousInFlightFailure => FirewallDispositionNarrowing::PostCustody(
                FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            ),
        }
    }
}

impl TryFrom<&str> for FirewallDisposition {
    type Error = FirewallErrorConstructionError;

    fn try_from(name: &str) -> FirewallDispositionAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallPreEffectDisposition {
    /// Complete ordered array of all [`FirewallPreEffectDisposition`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`FirewallPreEffectDisposition`].
    pub fn try_from_name(name: &str) -> FirewallPreEffectDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallErrorDomain::PreEffectDisposition,
            name,
        )
    }

    /// Infallibly widens `self` into [`FirewallDisposition`] preserving canonical spelling identity.
    #[must_use]
    pub const fn into_disposition(self) -> FirewallDisposition {
        match self {
            Self::ValueRefusal => FirewallDisposition::ValueRefusal,
            Self::PreEffectFailure => FirewallDisposition::PreEffectFailure,
        }
    }
}

impl TryFrom<&str> for FirewallPreEffectDisposition {
    type Error = FirewallErrorConstructionError;

    fn try_from(name: &str) -> FirewallPreEffectDispositionAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallPostCustodyDisposition {
    /// Complete ordered array of all [`FirewallPostCustodyDisposition`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`FirewallPostCustodyDisposition`].
    pub fn try_from_name(name: &str) -> FirewallPostCustodyDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallErrorDomain::PostCustodyDisposition,
            name,
        )
    }

    /// Infallibly widens `self` into [`FirewallDisposition`] preserving canonical spelling identity.
    #[must_use]
    pub const fn into_disposition(self) -> FirewallDisposition {
        match self {
            Self::SettledPostEffectFailure => FirewallDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlightFailure => FirewallDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl TryFrom<&str> for FirewallPostCustodyDisposition {
    type Error = FirewallErrorConstructionError;

    fn try_from(name: &str) -> FirewallPostCustodyDispositionAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallCauseKind {
    /// Complete ordered array of all [`FirewallCauseKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`FirewallCauseKind`].
    pub fn try_from_name(name: &str) -> FirewallCauseKindAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallErrorDomain::CauseKind, name)
    }
}

impl TryFrom<&str> for FirewallCauseKind {
    type Error = FirewallErrorConstructionError;

    fn try_from(name: &str) -> FirewallCauseKindAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallRefusalKind {
    /// Complete ordered array of all [`FirewallRefusalKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`FirewallRefusalKind`].
    pub fn try_from_name(name: &str) -> FirewallRefusalKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallErrorDomain::RefusalKind,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallRefusalKind {
    type Error = FirewallErrorConstructionError;

    fn try_from(name: &str) -> FirewallRefusalKindAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallReceiptSlot {
    /// Complete ordered array of all [`FirewallReceiptSlot`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::RuleSpec,
        Self::PresenceAuthorization,
        Self::CrossSlotRelation,
        Self::StagePlanParameters,
        Self::InvocationEnvelope,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RuleSpec => "rule_spec",
            Self::PresenceAuthorization => "presence_authorization",
            Self::CrossSlotRelation => "cross_slot_relation",
            Self::StagePlanParameters => "stage_plan_parameters",
            Self::InvocationEnvelope => "invocation_envelope",
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`FirewallReceiptSlot`].
    pub fn try_from_name(name: &str) -> FirewallReceiptSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallErrorDomain::ReceiptSlot,
            name,
        )
    }

    /// Maps an input slot from [`crate::declaration`] onto its matching [`FirewallReceiptSlot`] preserving spelling parity.
    #[must_use]
    pub const fn from_input_slot(slot: FirewallInputSlot) -> Self {
        match slot {
            FirewallInputSlot::RuleSpec => Self::RuleSpec,
            FirewallInputSlot::PresenceAuthorization => Self::PresenceAuthorization,
        }
    }
}

impl TryFrom<&str> for FirewallReceiptSlot {
    type Error = FirewallErrorConstructionError;

    fn try_from(name: &str) -> FirewallReceiptSlotAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallRecoveryAction {
    /// Complete ordered array of all [`FirewallRecoveryAction`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::ReverifyConsentedRuleInput,
        Self::CheckConfiguredAdapterSelection,
        Self::RetryPreEffectWithRecoveredInputs,
        Self::AwaitActiveLeaseOrReconcile,
        Self::InspectSettledOutcomeOrCompensate,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReverifyConsentedRuleInput => "reverify_consented_rule_input",
            Self::CheckConfiguredAdapterSelection => "check_configured_adapter_selection",
            Self::RetryPreEffectWithRecoveredInputs => "retry_pre_effect_with_recovered_inputs",
            Self::AwaitActiveLeaseOrReconcile => "await_active_lease_or_reconcile",
            Self::InspectSettledOutcomeOrCompensate => "inspect_settled_outcome_or_compensate",
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`FirewallRecoveryAction`].
    pub fn try_from_name(name: &str) -> FirewallRecoveryActionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallErrorDomain::RecoveryAction,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallRecoveryAction {
    type Error = FirewallErrorConstructionError;

    fn try_from(name: &str) -> FirewallRecoveryActionAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallPreEffectRefusalDetail {
    /// Projects `self` onto its closed [`FirewallRefusalKind`].
    #[must_use]
    pub const fn kind(self) -> FirewallRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => FirewallRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => FirewallRefusalKind::UnselectedIdentifier,
            Self::LiveLeaseConflict => FirewallRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => FirewallRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                FirewallRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Infallibly widens `self` into [`FirewallRefusalDetail`] with zero runtime checks.
    #[must_use]
    pub const fn into_refusal_detail(self) -> FirewallRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { slot } => FirewallRefusalDetail::ReceiptFormRefusal { slot },
            Self::UnselectedIdentifier { identifier } => {
                FirewallRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => FirewallRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => FirewallRefusalDetail::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                FirewallRefusalDetail::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl FirewallRefusalDetail {
    /// Projects `self` onto its closed [`FirewallRefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> FirewallRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => FirewallRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => FirewallRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => FirewallRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => FirewallRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => FirewallRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                FirewallRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Consumes `self` into non-replay [`FirewallPreEffectRefusalDetail`] vs settled data-only [`FirewallRefusalDetailNarrowing::ReplayedFailure`].
    #[must_use]
    pub fn into_narrowing(self) -> FirewallRefusalDetailNarrowing {
        match self {
            Self::ReceiptFormRefusal { slot } => FirewallRefusalDetailNarrowing::PreEffect(
                FirewallPreEffectRefusalDetail::ReceiptFormRefusal { slot },
            ),
            Self::UnselectedIdentifier { identifier } => FirewallRefusalDetailNarrowing::PreEffect(
                FirewallPreEffectRefusalDetail::UnselectedIdentifier { identifier },
            ),
            Self::ReplayedFailure { outcome } => {
                FirewallRefusalDetailNarrowing::ReplayedFailure(outcome)
            }
            Self::LiveLeaseConflict => FirewallRefusalDetailNarrowing::PreEffect(
                FirewallPreEffectRefusalDetail::LiveLeaseConflict,
            ),
            Self::KeyPayloadMismatch => FirewallRefusalDetailNarrowing::PreEffect(
                FirewallPreEffectRefusalDetail::KeyPayloadMismatch,
            ),
            Self::AlreadyClaimedSingleUseOutput => FirewallRefusalDetailNarrowing::PreEffect(
                FirewallPreEffectRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
        }
    }
}

impl FirewallErrorCause {
    /// Classifies whether `self` carries an opaque member source or a closed family-level refusal detail.
    #[must_use]
    pub const fn kind(&self) -> FirewallCauseKind {
        match self {
            Self::MemberSource(_) => FirewallCauseKind::MemberSource,
            Self::RefusalDetail(_) => FirewallCauseKind::RefusalDetail,
        }
    }

    /// Borrows the uniquely owned opaque member error when `self` is [`Self::MemberSource`].
    #[must_use]
    pub fn member_source(&self) -> FirewallMemberSourceBorrow<'_> {
        match self {
            Self::MemberSource(source) => Some(source.as_ref()),
            Self::RefusalDetail(_) => None,
        }
    }

    /// Downcasts the opaque member error by shared reference when `self` holds concrete error type `E`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match self {
            Self::MemberSource(source) => source.downcast_ref::<E>(),
            Self::RefusalDetail(_) => None,
        }
    }

    /// Borrows the closed [`FirewallRefusalDetail`] when `self` is [`Self::RefusalDetail`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&FirewallRefusalDetail> {
        match self {
            Self::MemberSource(_) => None,
            Self::RefusalDetail(detail) => Some(detail),
        }
    }
}

impl PartialEq for FirewallErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(left), Self::RefusalDetail(right)) => left == right,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for FirewallErrorCause {}
