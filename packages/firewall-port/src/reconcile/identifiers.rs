//! Closed unit domain, encoding-version, resolution-kind, and escalation-disposition identifier implementations for [`super`].

use super::interface::{
    FirewallEscalationDisposition, FirewallEscalationDispositionAdmissionReturn,
    FirewallOutcomeCodecError, FirewallOutcomeEncodingVersion,
    FirewallOutcomeEncodingVersionAdmissionReturn, FirewallReconcileDomain,
    FirewallReconcileDomainAdmissionReturn, FirewallReconciliationResolutionKind,
    FirewallReconciliationResolutionKindAdmissionReturn, InternalOutcomeDecodeReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: FirewallReconcileDomain,
    candidate: &str,
) -> InternalOutcomeDecodeReturn<T> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(FirewallOutcomeCodecError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: FirewallReconcileDomain,
    wire_code: u8,
) -> InternalOutcomeDecodeReturn<T> {
    if wire_code == 0_u8 {
        return Err(FirewallOutcomeCodecError::UnknownWireCode { domain, wire_code });
    }
    for &variant in all {
        if code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(FirewallOutcomeCodecError::UnknownWireCode { domain, wire_code })
}

impl FirewallReconcileDomain {
    /// Complete ordered array of all [`FirewallReconcileDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::OutcomeEncodingVersion,
        Self::ResolutionKind,
        Self::EscalationDisposition,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::OutcomeEncodingVersion => "outcome_encoding_version",
            Self::ResolutionKind => "resolution_kind",
            Self::EscalationDisposition => "escalation_disposition",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=4_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::OutcomeEncodingVersion => 2_u8,
            Self::ResolutionKind => 3_u8,
            Self::EscalationDisposition => 4_u8,
        }
    }

    /// Admits a canonical boundary spelling into [`FirewallReconcileDomain`].
    pub fn try_from_name(name: &str) -> FirewallReconcileDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Admits a nonzero wire code into [`FirewallReconcileDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> FirewallReconcileDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for FirewallReconcileDomain {
    type Error = FirewallOutcomeCodecError;

    fn try_from(name: &str) -> FirewallReconcileDomainAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl TryFrom<u8> for FirewallReconcileDomain {
    type Error = FirewallOutcomeCodecError;

    fn try_from(wire_code: u8) -> FirewallReconcileDomainAdmissionReturn {
        Self::try_from_wire_code(wire_code)
    }
}

impl FirewallOutcomeEncodingVersion {
    /// Complete ordered array of all [`FirewallOutcomeEncodingVersion`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Distinct nonzero wire code (`1_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits a canonical boundary spelling into [`FirewallOutcomeEncodingVersion`].
    pub fn try_from_name(name: &str) -> FirewallOutcomeEncodingVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallReconcileDomain::OutcomeEncodingVersion,
            name,
        )
    }

    /// Admits a nonzero additive encoding version wire code, refusing `0_u8` or unknown codes with [`FirewallOutcomeCodecError::UnsupportedEncodingVersion`].
    pub fn try_from_wire_code(wire_code: u8) -> FirewallOutcomeEncodingVersionAdmissionReturn {
        for &variant in &Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(FirewallOutcomeCodecError::UnsupportedEncodingVersion { wire_code })
    }
}

impl TryFrom<&str> for FirewallOutcomeEncodingVersion {
    type Error = FirewallOutcomeCodecError;

    fn try_from(name: &str) -> FirewallOutcomeEncodingVersionAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl TryFrom<u8> for FirewallOutcomeEncodingVersion {
    type Error = FirewallOutcomeCodecError;

    fn try_from(wire_code: u8) -> FirewallOutcomeEncodingVersionAdmissionReturn {
        Self::try_from_wire_code(wire_code)
    }
}

impl FirewallReconciliationResolutionKind {
    /// Complete ordered array of all [`FirewallReconciliationResolutionKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::SettledReplay,
        Self::ObservedOnHost,
        Self::ReexecutedUnderLease,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledReplay => "settled_replay",
            Self::ObservedOnHost => "observed_on_host",
            Self::ReexecutedUnderLease => "reexecuted_under_lease",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=3_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SettledReplay => 1_u8,
            Self::ObservedOnHost => 2_u8,
            Self::ReexecutedUnderLease => 3_u8,
        }
    }

    /// Admits a canonical boundary spelling into [`FirewallReconciliationResolutionKind`].
    pub fn try_from_name(name: &str) -> FirewallReconciliationResolutionKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallReconcileDomain::ResolutionKind,
            name,
        )
    }

    /// Admits a nonzero wire code into [`FirewallReconciliationResolutionKind`].
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> FirewallReconciliationResolutionKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FirewallReconcileDomain::ResolutionKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FirewallReconciliationResolutionKind {
    type Error = FirewallOutcomeCodecError;

    fn try_from(name: &str) -> FirewallReconciliationResolutionKindAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl TryFrom<u8> for FirewallReconciliationResolutionKind {
    type Error = FirewallOutcomeCodecError;

    fn try_from(wire_code: u8) -> FirewallReconciliationResolutionKindAdmissionReturn {
        Self::try_from_wire_code(wire_code)
    }
}

impl FirewallEscalationDisposition {
    /// Complete ordered array of all [`FirewallEscalationDisposition`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [Self::Clear, Self::RetryAfterLapse, Self::EscalateToOperator];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::RetryAfterLapse => "retry_after_lapse",
            Self::EscalateToOperator => "escalate_to_operator",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=3_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Clear => 1_u8,
            Self::RetryAfterLapse => 2_u8,
            Self::EscalateToOperator => 3_u8,
        }
    }

    /// Admits a canonical boundary spelling into [`FirewallEscalationDisposition`].
    pub fn try_from_name(name: &str) -> FirewallEscalationDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallReconcileDomain::EscalationDisposition,
            name,
        )
    }

    /// Admits a nonzero wire code into [`FirewallEscalationDisposition`].
    pub fn try_from_wire_code(wire_code: u8) -> FirewallEscalationDispositionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FirewallReconcileDomain::EscalationDisposition,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FirewallEscalationDisposition {
    type Error = FirewallOutcomeCodecError;

    fn try_from(name: &str) -> FirewallEscalationDispositionAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl TryFrom<u8> for FirewallEscalationDisposition {
    type Error = FirewallOutcomeCodecError;

    fn try_from(wire_code: u8) -> FirewallEscalationDispositionAdmissionReturn {
        Self::try_from_wire_code(wire_code)
    }
}
