//! Implementations of boundary-admitted unit closed-set identifiers (`ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, and `TryFrom`) for [`super`].

use super::interface::{
    CasCommitVisibility, CasCommitVisibilityAdmissionReturn, CasCompensationOutcomeKind,
    CasCompensationOutcomeKindAdmissionReturn, CasInvocationEnvelopeKind,
    CasInvocationEnvelopeKindAdmissionReturn, CasPortDomain, CasPortDomainAdmissionReturn,
    CasPortValidationError, InternalPortAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: CasPortDomain,
    candidate: &str,
) -> InternalPortAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(CasPortValidationError::UnknownBoundarySpelling { domain })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: CasPortDomain,
    wire_code: u8,
) -> InternalPortAdmissionReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(CasPortValidationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_port_boundary_admissions {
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
            type Error = CasPortValidationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = CasPortValidationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl CasPortDomain {
    /// Complete ordered slice of all four [`CasPortDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::CommitVisibility,
        Self::CompensationOutcomeKind,
        Self::InvocationEnvelopeKind,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::CommitVisibility => "commit_visibility",
            Self::CompensationOutcomeKind => "compensation_outcome_kind",
            Self::InvocationEnvelopeKind => "invocation_envelope_kind",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=4_u8`) for this closed domain identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::CommitVisibility => 2,
            Self::CompensationOutcomeKind => 3,
            Self::InvocationEnvelopeKind => 4,
        }
    }
}
impl_port_boundary_admissions!(
    CasPortDomain,
    CasPortDomainAdmissionReturn,
    CasPortDomain::Domain
);

impl CasCommitVisibility {
    /// Complete ordered slice of both [`CasCommitVisibility`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::ServeableFinalized, Self::ProvisionalAwaitingFinalizer];

    /// Total canonical lowercase snake-case spelling for this commit visibility classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ServeableFinalized => "serveable_finalized",
            Self::ProvisionalAwaitingFinalizer => "provisional_awaiting_finalizer",
        }
    }

    /// Distinct nonzero wire code (`1_u8`, `2_u8`) for this commit visibility classification.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ServeableFinalized => 1,
            Self::ProvisionalAwaitingFinalizer => 2,
        }
    }
}
impl_port_boundary_admissions!(
    CasCommitVisibility,
    CasCommitVisibilityAdmissionReturn,
    CasPortDomain::CommitVisibility
);

impl CasCompensationOutcomeKind {
    /// Complete ordered slice of both [`CasCompensationOutcomeKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::ProvisionalRemoved, Self::AlreadyAbsentOrCompensated];

    /// Total canonical lowercase snake-case spelling for this compensation outcome classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProvisionalRemoved => "provisional_removed",
            Self::AlreadyAbsentOrCompensated => "already_absent_or_compensated",
        }
    }

    /// Distinct nonzero wire code (`1_u8`, `2_u8`) for this compensation outcome classification.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ProvisionalRemoved => 1,
            Self::AlreadyAbsentOrCompensated => 2,
        }
    }
}
impl_port_boundary_admissions!(
    CasCompensationOutcomeKind,
    CasCompensationOutcomeKindAdmissionReturn,
    CasPortDomain::CompensationOutcomeKind
);

impl CasInvocationEnvelopeKind {
    /// Complete ordered slice of both [`CasInvocationEnvelopeKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Fresh, Self::ResumeByKey];

    /// Total canonical lowercase snake-case spelling for this invocation envelope classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::ResumeByKey => "resume_by_key",
        }
    }

    /// Distinct nonzero wire code (`1_u8`, `2_u8`) for this invocation envelope classification.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Fresh => 1,
            Self::ResumeByKey => 2,
        }
    }
}
impl_port_boundary_admissions!(
    CasInvocationEnvelopeKind,
    CasInvocationEnvelopeKindAdmissionReturn,
    CasPortDomain::InvocationEnvelopeKind
);
