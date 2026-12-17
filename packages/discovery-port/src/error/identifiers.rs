//! Closed identifier `ALL` slices, canonical snake-case spellings, `Display` rendering, nonzero `u8` wire codes, boundary admissions, and non-authoritative failure-disposition policies for [`super`].

use std::fmt::{Display, Formatter};

use super::interface::{
    DiscoveryAggregationFailurePolicy, DiscoveryAggregationFailurePolicyAdmissionReturn,
    DiscoveryDisposition, DiscoveryDispositionAdmissionReturn, DiscoveryErrorCauseKind,
    DiscoveryErrorCauseKindAdmissionReturn, DiscoveryErrorDomain,
    DiscoveryErrorDomainAdmissionReturn, DiscoveryErrorIdentifierAdmissionError,
    DiscoveryRefusalKind, DiscoveryRefusalKindAdmissionReturn,
};

macro_rules! impl_closed_error_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text matching one variant in `Self::ALL` or fails closed with [`DiscoveryErrorIdentifierAdmissionError::IdentifierName`].
            pub fn try_from_name(name: &str) -> $ret {
                for variant in Self::ALL {
                    if variant.name() == name {
                        return Ok(variant);
                    }
                }
                Err(DiscoveryErrorIdentifierAdmissionError::IdentifierName {
                    domain: $domain,
                    unrecognized_name: name.to_owned(),
                })
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.name())
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = DiscoveryErrorIdentifierAdmissionError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = DiscoveryErrorIdentifierAdmissionError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl DiscoveryErrorDomain {
    /// Complete ordered array of all five closed [`DiscoveryErrorDomain`] variants.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::Disposition,
        Self::AggregationFailurePolicy,
        Self::CauseKind,
        Self::RefusalKind,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::AggregationFailurePolicy => "aggregation_failure_policy",
            Self::CauseKind => "cause_kind",
            Self::RefusalKind => "refusal_kind",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Disposition => 2_u8,
            Self::AggregationFailurePolicy => 3_u8,
            Self::CauseKind => 4_u8,
            Self::RefusalKind => 5_u8,
        }
    }

    /// Admits a nonzero boundary `u8` wire code (`1_u8..=5_u8`) or fails closed with [`DiscoveryErrorIdentifierAdmissionError::WireCode`].
    pub const fn try_from_wire_code(wire_code: u8) -> DiscoveryErrorDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::Disposition),
            3_u8 => Ok(Self::AggregationFailurePolicy),
            4_u8 => Ok(Self::CauseKind),
            5_u8 => Ok(Self::RefusalKind),
            0_u8 | 6_u8..=u8::MAX => Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl_closed_error_identifier_admissions!(
    DiscoveryErrorDomain,
    DiscoveryErrorDomainAdmissionReturn,
    DiscoveryErrorDomain::Domain
);

impl DiscoveryDisposition {
    /// Complete ordered array of all four closed [`DiscoveryDisposition`] variants in ascending severity order.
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

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Admits a nonzero boundary `u8` wire code (`1_u8..=4_u8`) or fails closed with [`DiscoveryErrorIdentifierAdmissionError::WireCode`].
    pub const fn try_from_wire_code(wire_code: u8) -> DiscoveryDispositionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ValueRefusal),
            2_u8 => Ok(Self::PreEffectFailure),
            3_u8 => Ok(Self::SettledPostEffectFailure),
            4_u8 => Ok(Self::AmbiguousInFlightFailure),
            0_u8 | 5_u8..=u8::MAX => Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
                domain: DiscoveryErrorDomain::Disposition,
                wire_code,
            }),
        }
    }

    /// Classifies whether this disposition isolates a single non-authoritative source while sibling sources remain (`SW-02`) or aborts stage aggregation immediately.
    #[must_use]
    pub const fn aggregation_policy(self) -> DiscoveryAggregationFailurePolicy {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => {
                DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource
            }
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => {
                DiscoveryAggregationFailurePolicy::AbortStageImmediately
            }
        }
    }
}

impl_closed_error_identifier_admissions!(
    DiscoveryDisposition,
    DiscoveryDispositionAdmissionReturn,
    DiscoveryErrorDomain::Disposition
);

impl DiscoveryAggregationFailurePolicy {
    /// Complete ordered array of all two closed [`DiscoveryAggregationFailurePolicy`] variants.
    pub const ALL: [Self; 2] = [
        Self::IsolateNonAuthoritativeSource,
        Self::AbortStageImmediately,
    ];

    /// Total canonical lowercase snake-case spelling for this aggregation failure policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IsolateNonAuthoritativeSource => "isolate_non_authoritative_source",
            Self::AbortStageImmediately => "abort_stage_immediately",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::IsolateNonAuthoritativeSource => 1_u8,
            Self::AbortStageImmediately => 2_u8,
        }
    }

    /// Admits a nonzero boundary `u8` wire code (`1_u8` or `2_u8`) or fails closed with [`DiscoveryErrorIdentifierAdmissionError::WireCode`].
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> DiscoveryAggregationFailurePolicyAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::IsolateNonAuthoritativeSource),
            2_u8 => Ok(Self::AbortStageImmediately),
            0_u8 | 3_u8..=u8::MAX => Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
                domain: DiscoveryErrorDomain::AggregationFailurePolicy,
                wire_code,
            }),
        }
    }
}

impl_closed_error_identifier_admissions!(
    DiscoveryAggregationFailurePolicy,
    DiscoveryAggregationFailurePolicyAdmissionReturn,
    DiscoveryErrorDomain::AggregationFailurePolicy
);

impl DiscoveryErrorCauseKind {
    /// Complete ordered array of all three closed [`DiscoveryErrorCauseKind`] variants.
    pub const ALL: [Self; 3] = [
        Self::OpaqueMemberSource,
        Self::FamilyRefusalDetail,
        Self::ExhaustedNonAuthoritativeSources,
    ];

    /// Total canonical lowercase snake-case spelling for this discovery error cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OpaqueMemberSource => "opaque_member_source",
            Self::FamilyRefusalDetail => "family_refusal_detail",
            Self::ExhaustedNonAuthoritativeSources => "exhausted_non_authoritative_sources",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::OpaqueMemberSource => 1_u8,
            Self::FamilyRefusalDetail => 2_u8,
            Self::ExhaustedNonAuthoritativeSources => 3_u8,
        }
    }

    /// Admits a nonzero boundary `u8` wire code (`1_u8..=3_u8`) or fails closed with [`DiscoveryErrorIdentifierAdmissionError::WireCode`].
    pub const fn try_from_wire_code(wire_code: u8) -> DiscoveryErrorCauseKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::OpaqueMemberSource),
            2_u8 => Ok(Self::FamilyRefusalDetail),
            3_u8 => Ok(Self::ExhaustedNonAuthoritativeSources),
            0_u8 | 4_u8..=u8::MAX => Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
                domain: DiscoveryErrorDomain::CauseKind,
                wire_code,
            }),
        }
    }
}

impl_closed_error_identifier_admissions!(
    DiscoveryErrorCauseKind,
    DiscoveryErrorCauseKindAdmissionReturn,
    DiscoveryErrorDomain::CauseKind
);

impl DiscoveryRefusalKind {
    /// Complete ordered array of all fifteen closed [`DiscoveryRefusalKind`] variants.
    pub const ALL: [Self; 15] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
        Self::UnsupportedResumeEnvelope,
        Self::Declaration,
        Self::SwarmLocators,
        Self::SourceAggregation,
        Self::QueryObjectRootMismatch,
        Self::CandidateObjectRootMismatch,
        Self::CandidateCommitmentSchemeMismatch,
        Self::CandidateSourceAttributionMismatch,
        Self::DisallowedCandidatePeerEndpoint,
    ];

    /// Total canonical lowercase snake-case spelling for this refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
            Self::UnsupportedResumeEnvelope => "unsupported_resume_envelope",
            Self::Declaration => "declaration",
            Self::SwarmLocators => "swarm_locators",
            Self::SourceAggregation => "source_aggregation",
            Self::QueryObjectRootMismatch => "query_object_root_mismatch",
            Self::CandidateObjectRootMismatch => "candidate_object_root_mismatch",
            Self::CandidateCommitmentSchemeMismatch => "candidate_commitment_scheme_mismatch",
            Self::CandidateSourceAttributionMismatch => "candidate_source_attribution_mismatch",
            Self::DisallowedCandidatePeerEndpoint => "disallowed_candidate_peer_endpoint",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=15_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReceiptFormRefusal => 1_u8,
            Self::UnselectedIdentifier => 2_u8,
            Self::ReplayedFailure => 3_u8,
            Self::LiveLeaseConflict => 4_u8,
            Self::KeyPayloadMismatch => 5_u8,
            Self::AlreadyClaimedSingleUseOutput => 6_u8,
            Self::UnsupportedResumeEnvelope => 7_u8,
            Self::Declaration => 8_u8,
            Self::SwarmLocators => 9_u8,
            Self::SourceAggregation => 10_u8,
            Self::QueryObjectRootMismatch => 11_u8,
            Self::CandidateObjectRootMismatch => 12_u8,
            Self::CandidateCommitmentSchemeMismatch => 13_u8,
            Self::CandidateSourceAttributionMismatch => 14_u8,
            Self::DisallowedCandidatePeerEndpoint => 15_u8,
        }
    }

    /// Admits a nonzero boundary `u8` wire code (`1_u8..=15_u8`) or fails closed with [`DiscoveryErrorIdentifierAdmissionError::WireCode`].
    pub const fn try_from_wire_code(wire_code: u8) -> DiscoveryRefusalKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ReceiptFormRefusal),
            2_u8 => Ok(Self::UnselectedIdentifier),
            3_u8 => Ok(Self::ReplayedFailure),
            4_u8 => Ok(Self::LiveLeaseConflict),
            5_u8 => Ok(Self::KeyPayloadMismatch),
            6_u8 => Ok(Self::AlreadyClaimedSingleUseOutput),
            7_u8 => Ok(Self::UnsupportedResumeEnvelope),
            8_u8 => Ok(Self::Declaration),
            9_u8 => Ok(Self::SwarmLocators),
            10_u8 => Ok(Self::SourceAggregation),
            11_u8 => Ok(Self::QueryObjectRootMismatch),
            12_u8 => Ok(Self::CandidateObjectRootMismatch),
            13_u8 => Ok(Self::CandidateCommitmentSchemeMismatch),
            14_u8 => Ok(Self::CandidateSourceAttributionMismatch),
            15_u8 => Ok(Self::DisallowedCandidatePeerEndpoint),
            0_u8 | 16_u8..=u8::MAX => Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
                domain: DiscoveryErrorDomain::RefusalKind,
                wire_code,
            }),
        }
    }
}

impl_closed_error_identifier_admissions!(
    DiscoveryRefusalKind,
    DiscoveryRefusalKindAdmissionReturn,
    DiscoveryErrorDomain::RefusalKind
);
