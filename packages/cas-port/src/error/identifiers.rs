//! Implementations of boundary-admitted unit closed sets, disposition narrowings, mutating-operation target widening, and `CasErrorAdmissionError` formatting for [`super`].

use std::fmt::{Display, Formatter};

use crate::declaration::{CasOperationKind, CasPrimaryIrreversibleOperationKind};

use super::interface::{
    CasDisposition, CasDispositionAdmissionReturn, CasDispositionNarrowing, CasErrorAdmissionError,
    CasErrorDomain, CasErrorDomainAdmissionReturn, CasIrreversibleOperationTarget,
    CasPostCustodyDisposition, CasPostCustodyDispositionAdmissionReturn, CasPreEffectDisposition,
    CasPreEffectDispositionAdmissionReturn, CasRecoveryAction, CasRecoveryActionAdmissionReturn,
    InternalErrorAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: CasErrorDomain,
    candidate: &str,
) -> InternalErrorAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(CasErrorAdmissionError::UnknownBoundarySpelling { domain })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: CasErrorDomain,
    wire_code: u8,
) -> InternalErrorAdmissionReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(CasErrorAdmissionError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_boundary_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into this closed set by matching [`Self::name`] across [`Self::ALL`].
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary nonzero `u8` wire code into this closed set across [`Self::ALL`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = CasErrorAdmissionError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = CasErrorAdmissionError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl CasErrorDomain {
    /// Complete ordered slice of all five [`CasErrorDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::Disposition,
        Self::PreEffectDisposition,
        Self::PostCustodyDisposition,
        Self::RecoveryAction,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::PreEffectDisposition => "pre_effect_disposition",
            Self::PostCustodyDisposition => "post_custody_disposition",
            Self::RecoveryAction => "recovery_action",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=5_u8`) for this closed domain identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::Disposition => 2,
            Self::PreEffectDisposition => 3,
            Self::PostCustodyDisposition => 4,
            Self::RecoveryAction => 5,
        }
    }
}
impl_boundary_admissions!(
    CasErrorDomain,
    CasErrorDomainAdmissionReturn,
    CasErrorDomain::Domain
);

impl CasDisposition {
    /// Complete ordered slice of all four [`CasDisposition`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=4_u8`) for this failure disposition.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1,
            Self::PreEffectFailure => 2,
            Self::SettledPostEffectFailure => 3,
            Self::AmbiguousInFlightFailure => 4,
        }
    }

    /// Returns `true` for pre-custody dispositions (`ValueRefusal`, `PreEffectFailure`) eligible to return unconsumed single-use inputs by move (`XA-04`), and `false` for post-custody dispositions.
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Consumes this disposition and partitions it into [`CasDispositionNarrowing`] with zero runtime re-checking.
    #[must_use]
    pub const fn into_narrowing(self) -> CasDispositionNarrowing {
        match self {
            Self::ValueRefusal => {
                CasDispositionNarrowing::PreEffect(CasPreEffectDisposition::ValueRefusal)
            }
            Self::PreEffectFailure => {
                CasDispositionNarrowing::PreEffect(CasPreEffectDisposition::PreEffectFailure)
            }
            Self::SettledPostEffectFailure => CasDispositionNarrowing::PostCustody(
                CasPostCustodyDisposition::SettledPostEffectFailure,
            ),
            Self::AmbiguousInFlightFailure => CasDispositionNarrowing::PostCustody(
                CasPostCustodyDisposition::AmbiguousInFlightFailure,
            ),
        }
    }
}
impl_boundary_admissions!(
    CasDisposition,
    CasDispositionAdmissionReturn,
    CasErrorDomain::Disposition
);

impl CasPreEffectDisposition {
    /// Complete ordered slice of both [`CasPreEffectDisposition`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Total canonical lowercase snake-case spelling for this pre-effect disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Distinct nonzero wire code (`1_u8`, `2_u8`) for this pre-effect disposition.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1,
            Self::PreEffectFailure => 2,
        }
    }

    /// Total infallible widening back into [`CasDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> CasDisposition {
        match self {
            Self::ValueRefusal => CasDisposition::ValueRefusal,
            Self::PreEffectFailure => CasDisposition::PreEffectFailure,
        }
    }
}
impl_boundary_admissions!(
    CasPreEffectDisposition,
    CasPreEffectDispositionAdmissionReturn,
    CasErrorDomain::PreEffectDisposition
);

impl CasPostCustodyDisposition {
    /// Complete ordered slice of both [`CasPostCustodyDisposition`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this post-custody disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Distinct nonzero wire code (`1_u8`, `2_u8`) for this post-custody disposition.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SettledPostEffectFailure => 1,
            Self::AmbiguousInFlightFailure => 2,
        }
    }

    /// Total infallible widening back into [`CasDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> CasDisposition {
        match self {
            Self::SettledPostEffectFailure => CasDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlightFailure => CasDisposition::AmbiguousInFlightFailure,
        }
    }
}
impl_boundary_admissions!(
    CasPostCustodyDisposition,
    CasPostCustodyDispositionAdmissionReturn,
    CasErrorDomain::PostCustodyDisposition
);

impl CasRecoveryAction {
    /// Complete ordered slice of all eight [`CasRecoveryAction`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 8] = [
        Self::VerifyPlanAndMemberWiring,
        Self::DiscardStagedBytesAndRefetchVerifiedSource,
        Self::AdvanceToNextResolutionSource,
        Self::AdjustPlaintextQuotaOrUnpinInactiveProjects,
        Self::AwaitActiveLeaseOrReconcileLapsedKey,
        Self::IssueFreshIdempotencyKeyForDistinctPayload,
        Self::InspectSettledOutcomeAndCompensateOrEscalate,
        Self::InspectMemberAdapterDiagnosticsAndRetryPreEffect,
    ];

    /// Total canonical lowercase snake-case spelling for this safe recovery action (`XA-04`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::VerifyPlanAndMemberWiring => "verify_plan_and_member_wiring",
            Self::DiscardStagedBytesAndRefetchVerifiedSource => {
                "discard_staged_bytes_and_refetch_verified_source"
            }
            Self::AdvanceToNextResolutionSource => "advance_to_next_resolution_source",
            Self::AdjustPlaintextQuotaOrUnpinInactiveProjects => {
                "adjust_plaintext_quota_or_unpin_inactive_projects"
            }
            Self::AwaitActiveLeaseOrReconcileLapsedKey => {
                "await_active_lease_or_reconcile_lapsed_key"
            }
            Self::IssueFreshIdempotencyKeyForDistinctPayload => {
                "issue_fresh_idempotency_key_for_distinct_payload"
            }
            Self::InspectSettledOutcomeAndCompensateOrEscalate => {
                "inspect_settled_outcome_and_compensate_or_escalate"
            }
            Self::InspectMemberAdapterDiagnosticsAndRetryPreEffect => {
                "inspect_member_adapter_diagnostics_and_retry_pre_effect"
            }
        }
    }

    /// Distinct nonzero wire code (`1_u8..=8_u8`) for this safe recovery action.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::VerifyPlanAndMemberWiring => 1,
            Self::DiscardStagedBytesAndRefetchVerifiedSource => 2,
            Self::AdvanceToNextResolutionSource => 3,
            Self::AdjustPlaintextQuotaOrUnpinInactiveProjects => 4,
            Self::AwaitActiveLeaseOrReconcileLapsedKey => 5,
            Self::IssueFreshIdempotencyKeyForDistinctPayload => 6,
            Self::InspectSettledOutcomeAndCompensateOrEscalate => 7,
            Self::InspectMemberAdapterDiagnosticsAndRetryPreEffect => 8,
        }
    }
}
impl_boundary_admissions!(
    CasRecoveryAction,
    CasRecoveryActionAdmissionReturn,
    CasErrorDomain::RecoveryAction
);

impl CasIrreversibleOperationTarget {
    /// Complete ordered slice of all six mutating CAS operation targets in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::Primary(CasPrimaryIrreversibleOperationKind::CommitArtifact),
        Self::Primary(CasPrimaryIrreversibleOperationKind::PinProject),
        Self::Primary(CasPrimaryIrreversibleOperationKind::UnpinProject),
        Self::FinalizeCommit,
        Self::CompensateCommit,
        Self::EnforceQuotaEviction,
    ];

    /// Total infallible widening into the matching mutating [`CasOperationKind`] variant.
    #[must_use]
    pub const fn into_operation_kind(self) -> CasOperationKind {
        match self {
            Self::Primary(kind) => kind.into_operation_kind(),
            Self::FinalizeCommit => CasOperationKind::FinalizeCommit,
            Self::CompensateCommit => CasOperationKind::CompensateCommit,
            Self::EnforceQuotaEviction => CasOperationKind::EnforceQuotaEviction,
        }
    }
}

impl Display for CasErrorAdmissionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownBoundarySpelling { domain } => write!(
                formatter,
                "unrecognized CAS error boundary spelling in domain {}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                formatter,
                "unrecognized CAS error wire code {wire_code} in domain {}",
                domain.name()
            ),
        }
    }
}

impl std::error::Error for CasErrorAdmissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}
