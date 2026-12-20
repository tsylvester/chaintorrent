//! Closed-set identifier spellings, boundary text admission, disposition narrowing, receipt-slot conversions, and refusal-detail/cause projections for [`super`].

use std::fmt::{Display, Formatter};

use crate::declaration::LifecycleInputSlot;

use super::interface::{
    LifecycleCauseKind, LifecycleCauseKindAdmissionReturn, LifecycleDisposition,
    LifecycleDispositionAdmissionReturn, LifecycleDispositionNarrowing, LifecycleErrorCause,
    LifecycleErrorCauseRef, LifecycleErrorDomain, LifecycleErrorDomainAdmissionReturn,
    LifecycleErrorIdentifierError, LifecyclePostCustodyDisposition,
    LifecyclePostCustodyDispositionAdmissionReturn, LifecyclePreCustodyDisposition,
    LifecyclePreCustodyDispositionAdmissionReturn, LifecycleReceiptSlot,
    LifecycleReceiptSlotAdmissionReturn, LifecycleRecoveryAction,
    LifecycleRecoveryActionAdmissionReturn, LifecycleRefusalDetail, LifecycleRefusalKind,
    LifecycleRefusalKindAdmissionReturn, LifecycleVerifiedPreCustodyRefusalDetail,
};

macro_rules! impl_text_identifier {
    (
        $ty:ty,
        $ret:ty,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// All closed variants in strictly ascending derived `Ord` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Returns the canonical lowercase snake-case spelling for this closed variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Admits a boundary text spelling into its closed variant or fails closed.
            pub fn try_from_name(name: &str) -> $ret {
                for variant in Self::ALL {
                    if variant.name() == name {
                        return Ok(variant);
                    }
                }
                Err(LifecycleErrorIdentifierError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: name.to_owned(),
                })
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = LifecycleErrorIdentifierError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::try_from_name(value)
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.name())
            }
        }
    };
}

impl_text_identifier!(
    LifecycleErrorDomain,
    LifecycleErrorDomainAdmissionReturn,
    LifecycleErrorDomain::Domain,
    8,
    [
        (Domain, "domain"),
        (Disposition, "disposition"),
        (PreCustodyDisposition, "pre_custody_disposition"),
        (PostCustodyDisposition, "post_custody_disposition"),
        (ReceiptSlot, "receipt_slot"),
        (CauseKind, "cause_kind"),
        (RefusalKind, "refusal_kind"),
        (RecoveryAction, "recovery_action"),
    ]
);

impl_text_identifier!(
    LifecycleDisposition,
    LifecycleDispositionAdmissionReturn,
    LifecycleErrorDomain::Disposition,
    4,
    [
        (ValueRefusal, "value_refusal"),
        (PreEffectFailure, "pre_effect_failure"),
        (SettledPostEffectFailure, "settled_post_effect_failure"),
        (AmbiguousInFlightFailure, "ambiguous_in_flight_failure"),
    ]
);

impl_text_identifier!(
    LifecyclePreCustodyDisposition,
    LifecyclePreCustodyDispositionAdmissionReturn,
    LifecycleErrorDomain::PreCustodyDisposition,
    2,
    [
        (ValueRefusal, "value_refusal"),
        (PreEffectFailure, "pre_effect_failure"),
    ]
);

impl_text_identifier!(
    LifecyclePostCustodyDisposition,
    LifecyclePostCustodyDispositionAdmissionReturn,
    LifecycleErrorDomain::PostCustodyDisposition,
    2,
    [
        (SettledPostEffect, "settled_post_effect_failure"),
        (AmbiguousInFlight, "ambiguous_in_flight_failure"),
    ]
);

impl_text_identifier!(
    LifecycleReceiptSlot,
    LifecycleReceiptSlotAdmissionReturn,
    LifecycleErrorDomain::ReceiptSlot,
    3,
    [
        (Command, "command"),
        (Authorization, "authorization"),
        (Outcome, "outcome"),
    ]
);

impl_text_identifier!(
    LifecycleCauseKind,
    LifecycleCauseKindAdmissionReturn,
    LifecycleErrorDomain::CauseKind,
    2,
    [
        (MemberSource, "member_source"),
        (RefusalDetail, "refusal_detail"),
    ]
);

impl_text_identifier!(
    LifecycleRefusalKind,
    LifecycleRefusalKindAdmissionReturn,
    LifecycleErrorDomain::RefusalKind,
    6,
    [
        (ReceiptFormRefusal, "receipt_form_refusal"),
        (UnselectedIdentifier, "unselected_identifier"),
        (ReplayedFailure, "replayed_failure"),
        (LiveLeaseConflict, "live_lease_conflict"),
        (KeyPayloadMismatch, "key_payload_mismatch"),
        (
            AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output"
        ),
    ]
);

impl_text_identifier!(
    LifecycleRecoveryAction,
    LifecycleRecoveryActionAdmissionReturn,
    LifecycleErrorDomain::RecoveryAction,
    6,
    [
        (
            SupplyAcceptedLifecycleForm,
            "supply_accepted_lifecycle_form"
        ),
        (
            SelectRegisteredLifecycleMember,
            "select_registered_lifecycle_member"
        ),
        (AwaitOrReconcileLiveLease, "await_or_reconcile_live_lease"),
        (IssueFreshIdempotencyKey, "issue_fresh_idempotency_key"),
        (
            InspectObservedServiceSettlement,
            "inspect_observed_service_settlement"
        ),
        (
            RetryPreEffectLifecycleCall,
            "retry_pre_effect_lifecycle_call"
        ),
    ]
);

impl Display for LifecycleErrorIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown lifecycle error {} identifier: {}",
                domain.name(),
                unrecognized_name
            ),
        }
    }
}

impl std::error::Error for LifecycleErrorIdentifierError {}

impl LifecycleDisposition {
    /// Returns `true` when this disposition occurs before durable custody handoff and admits single-use authorization recovery.
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Partitions this disposition into pre-custody vs post-custody subsets without runtime re-checks.
    #[must_use]
    pub const fn into_narrowing(self) -> LifecycleDispositionNarrowing {
        match self {
            Self::ValueRefusal => LifecycleDispositionNarrowing::PreCustody(
                LifecyclePreCustodyDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => LifecycleDispositionNarrowing::PreCustody(
                LifecyclePreCustodyDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => LifecycleDispositionNarrowing::AfterCustodyHandoff(
                LifecyclePostCustodyDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => LifecycleDispositionNarrowing::AfterCustodyHandoff(
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
            ),
        }
    }
}

impl LifecyclePreCustodyDisposition {
    /// Widens this pre-custody disposition infallibly onto [`LifecycleDisposition`] preserving spelling identity.
    #[must_use]
    pub const fn into_disposition(self) -> LifecycleDisposition {
        match self {
            Self::ValueRefusal => LifecycleDisposition::ValueRefusal,
            Self::PreEffectFailure => LifecycleDisposition::PreEffectFailure,
        }
    }
}

impl LifecyclePostCustodyDisposition {
    /// Widens this post-custody disposition infallibly onto [`LifecycleDisposition`] preserving spelling identity.
    #[must_use]
    pub const fn into_disposition(self) -> LifecycleDisposition {
        match self {
            Self::SettledPostEffect => LifecycleDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => LifecycleDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl LifecycleReceiptSlot {
    /// Widens a [`LifecycleInputSlot`] infallibly onto its corresponding [`LifecycleReceiptSlot`].
    #[must_use]
    pub const fn from_input_slot(slot: LifecycleInputSlot) -> Self {
        match slot {
            LifecycleInputSlot::Command => Self::Command,
            LifecycleInputSlot::Authorization => Self::Authorization,
        }
    }

    /// Projects this receipt slot back onto [`LifecycleInputSlot`], returning `None` for [`Self::Outcome`].
    #[must_use]
    pub const fn input_slot(self) -> Option<LifecycleInputSlot> {
        match self {
            Self::Command => Some(LifecycleInputSlot::Command),
            Self::Authorization => Some(LifecycleInputSlot::Authorization),
            Self::Outcome => None,
        }
    }
}

impl From<LifecycleInputSlot> for LifecycleReceiptSlot {
    fn from(slot: LifecycleInputSlot) -> Self {
        Self::from_input_slot(slot)
    }
}

impl LifecycleVerifiedPreCustodyRefusalDetail {
    /// Returns the closed [`LifecycleRefusalKind`] classifying this refusal detail.
    #[must_use]
    pub const fn kind(self) -> LifecycleRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => LifecycleRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => LifecycleRefusalKind::UnselectedIdentifier,
            Self::LiveLeaseConflict => LifecycleRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => LifecycleRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                LifecycleRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Returns the canonical snake-case refusal identifier spelling for this detail.
    #[must_use]
    pub const fn refusal_name(self) -> &'static str {
        self.kind().name()
    }

    /// Widens this verified pre-custody refusal detail infallibly onto [`LifecycleRefusalDetail`].
    #[must_use]
    pub const fn into_refusal_detail(self) -> LifecycleRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                LifecycleRefusalDetail::ReceiptFormRefusal { expected_slot }
            }
            Self::UnselectedIdentifier { identifier } => {
                LifecycleRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => LifecycleRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => LifecycleRefusalDetail::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                LifecycleRefusalDetail::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl Display for LifecycleVerifiedPreCustodyRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(
                    f,
                    "{}(expected_slot={})",
                    self.refusal_name(),
                    expected_slot.name()
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "{}(identifier={})",
                    self.refusal_name(),
                    identifier.name()
                )
            }
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => f.write_str(self.refusal_name()),
        }
    }
}

impl LifecycleRefusalDetail {
    /// Returns the closed [`LifecycleRefusalKind`] classifying this refusal detail.
    #[must_use]
    pub const fn kind(&self) -> LifecycleRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => LifecycleRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => LifecycleRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => LifecycleRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => LifecycleRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => LifecycleRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                LifecycleRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Returns the canonical snake-case refusal identifier spelling for this detail.
    #[must_use]
    pub const fn refusal_name(&self) -> &'static str {
        self.kind().name()
    }
}

impl Display for LifecycleRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(
                    f,
                    "{}(expected_slot={})",
                    self.refusal_name(),
                    expected_slot.name()
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "{}(identifier={})",
                    self.refusal_name(),
                    identifier.name()
                )
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "{}(record_version={}, fencing_token={}, fact_kind={})",
                self.refusal_name(),
                outcome.record_version().name(),
                outcome.fencing_token().sequence(),
                outcome.observation().fact_kind().name()
            ),
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => f.write_str(self.refusal_name()),
        }
    }
}

impl LifecycleErrorCause {
    /// Returns the closed [`LifecycleCauseKind`] classifying this owned cause.
    #[must_use]
    pub const fn kind(&self) -> LifecycleCauseKind {
        match self {
            Self::MemberSource(_) => LifecycleCauseKind::MemberSource,
            Self::RefusalDetail(_) => LifecycleCauseKind::RefusalDetail,
        }
    }

    /// Borrows this owned cause as a [`LifecycleErrorCauseRef`].
    #[must_use]
    pub fn as_ref(&self) -> LifecycleErrorCauseRef<'_> {
        match self {
            Self::MemberSource(source) => LifecycleErrorCauseRef::MemberSource(source.as_ref()),
            Self::RefusalDetail(detail) => LifecycleErrorCauseRef::RefusalDetail(detail),
        }
    }
}

impl LifecycleErrorCauseRef<'_> {
    /// Returns the closed [`LifecycleCauseKind`] classifying this borrowed cause reference.
    #[must_use]
    pub const fn kind(self) -> LifecycleCauseKind {
        match self {
            Self::MemberSource(_) => LifecycleCauseKind::MemberSource,
            Self::RefusalDetail(_) => LifecycleCauseKind::RefusalDetail,
        }
    }
}
