//! Closed identifier tables, canonical spellings, `Display`, nonzero wire codes, boundary admissions, and state/kind projections for [`super`].

use std::fmt::{Display, Formatter};

use crate::error::DiscoveryDisposition;

use super::interface::{
    DiscoveryMaliciousBehavior, DiscoveryMaliciousBehaviorKind,
    DiscoveryMaliciousBehaviorKindAdmissionReturn, DiscoveryOuterEdgeFault,
    DiscoveryOuterEdgeFaultAdmissionReturn, DiscoveryPortContractCheck,
    DiscoveryPortContractCheckAdmissionReturn, DiscoveryPortSubstituteDomain,
    DiscoveryPortSubstituteDomainAdmissionReturn, DiscoveryPortSubstituteError,
    DiscoverySubstituteServiceMode, DiscoverySubstituteServiceModeAdmissionReturn,
    DiscoverySubstituteServiceState,
};

impl DiscoveryPortSubstituteDomain {
    /// Complete ordered array of all `5` closed [`DiscoveryPortSubstituteDomain`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::OuterEdgeFault,
        Self::ServiceMode,
        Self::MaliciousKind,
        Self::PortContractCheck,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::OuterEdgeFault => "outer_edge_fault",
            Self::ServiceMode => "service_mode",
            Self::MaliciousKind => "malicious_kind",
            Self::PortContractCheck => "port_contract_check",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`, with `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::OuterEdgeFault => 2_u8,
            Self::ServiceMode => 3_u8,
            Self::MaliciousKind => 4_u8,
            Self::PortContractCheck => 5_u8,
        }
    }

    /// Admits a boundary spelling into [`DiscoveryPortSubstituteDomain`], failing closed on any unrecognized text.
    pub fn try_from_name(name: &str) -> DiscoveryPortSubstituteDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(DiscoveryPortSubstituteError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero boundary `u8` wire code into [`DiscoveryPortSubstituteDomain`].
    pub const fn try_from_wire_code(wire_code: u8) -> DiscoveryPortSubstituteDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::OuterEdgeFault),
            3_u8 => Ok(Self::ServiceMode),
            4_u8 => Ok(Self::MaliciousKind),
            5_u8 => Ok(Self::PortContractCheck),
            _ => Err(DiscoveryPortSubstituteError::UnknownWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl Display for DiscoveryPortSubstituteDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for DiscoveryPortSubstituteDomain {
    type Error = DiscoveryPortSubstituteError;

    fn try_from(value: &str) -> DiscoveryPortSubstituteDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DiscoveryPortSubstituteDomain {
    type Error = DiscoveryPortSubstituteError;

    fn try_from(value: u8) -> DiscoveryPortSubstituteDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DiscoveryOuterEdgeFault {
    /// Complete ordered array of all `4` closed [`DiscoveryOuterEdgeFault`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::TransportUnavailable,
        Self::RequestDeadlineElapsed,
        Self::RemoteTargetRefusal,
        Self::RemoteProtocolCorruption,
    ];

    /// Total canonical lowercase snake-case spelling for this outer-edge fault.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TransportUnavailable => "transport_unavailable",
            Self::RequestDeadlineElapsed => "request_deadline_elapsed",
            Self::RemoteTargetRefusal => "remote_target_refusal",
            Self::RemoteProtocolCorruption => "remote_protocol_corruption",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`, with `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TransportUnavailable => 1_u8,
            Self::RequestDeadlineElapsed => 2_u8,
            Self::RemoteTargetRefusal => 3_u8,
            Self::RemoteProtocolCorruption => 4_u8,
        }
    }

    /// Maps this outer-edge fault onto its concrete-independent [`DiscoveryDisposition`].
    #[must_use]
    pub const fn disposition(self) -> DiscoveryDisposition {
        match self {
            Self::TransportUnavailable | Self::RequestDeadlineElapsed => {
                DiscoveryDisposition::PreEffectFailure
            }
            Self::RemoteTargetRefusal | Self::RemoteProtocolCorruption => {
                DiscoveryDisposition::ValueRefusal
            }
        }
    }

    /// Admits a boundary spelling into [`DiscoveryOuterEdgeFault`], failing closed on any unrecognized text.
    pub fn try_from_name(name: &str) -> DiscoveryOuterEdgeFaultAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(DiscoveryPortSubstituteError::UnknownIdentifierName {
            domain: DiscoveryPortSubstituteDomain::OuterEdgeFault,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero boundary `u8` wire code into [`DiscoveryOuterEdgeFault`].
    pub const fn try_from_wire_code(wire_code: u8) -> DiscoveryOuterEdgeFaultAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::TransportUnavailable),
            2_u8 => Ok(Self::RequestDeadlineElapsed),
            3_u8 => Ok(Self::RemoteTargetRefusal),
            4_u8 => Ok(Self::RemoteProtocolCorruption),
            _ => Err(DiscoveryPortSubstituteError::UnknownWireCode {
                domain: DiscoveryPortSubstituteDomain::OuterEdgeFault,
                wire_code,
            }),
        }
    }
}

impl Display for DiscoveryOuterEdgeFault {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for DiscoveryOuterEdgeFault {
    type Error = DiscoveryPortSubstituteError;

    fn try_from(value: &str) -> DiscoveryOuterEdgeFaultAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DiscoveryOuterEdgeFault {
    type Error = DiscoveryPortSubstituteError;

    fn try_from(value: u8) -> DiscoveryOuterEdgeFaultAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DiscoverySubstituteServiceMode {
    /// Complete ordered array of all `3` closed [`DiscoverySubstituteServiceMode`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::Available,
        Self::OuterEdgeFault,
        Self::MaliciousBehavior,
    ];

    /// Total canonical lowercase snake-case spelling for this service mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::OuterEdgeFault => "outer_edge_fault",
            Self::MaliciousBehavior => "malicious_behavior",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`, with `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Available => 1_u8,
            Self::OuterEdgeFault => 2_u8,
            Self::MaliciousBehavior => 3_u8,
        }
    }

    /// Admits a boundary spelling into [`DiscoverySubstituteServiceMode`].
    pub fn try_from_name(name: &str) -> DiscoverySubstituteServiceModeAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(DiscoveryPortSubstituteError::UnknownIdentifierName {
            domain: DiscoveryPortSubstituteDomain::ServiceMode,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero boundary `u8` wire code into [`DiscoverySubstituteServiceMode`].
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> DiscoverySubstituteServiceModeAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Available),
            2_u8 => Ok(Self::OuterEdgeFault),
            3_u8 => Ok(Self::MaliciousBehavior),
            _ => Err(DiscoveryPortSubstituteError::UnknownWireCode {
                domain: DiscoveryPortSubstituteDomain::ServiceMode,
                wire_code,
            }),
        }
    }
}

impl Display for DiscoverySubstituteServiceMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for DiscoverySubstituteServiceMode {
    type Error = DiscoveryPortSubstituteError;

    fn try_from(value: &str) -> DiscoverySubstituteServiceModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DiscoverySubstituteServiceMode {
    type Error = DiscoveryPortSubstituteError;

    fn try_from(value: u8) -> DiscoverySubstituteServiceModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DiscoveryMaliciousBehaviorKind {
    /// Complete ordered array of all `6` closed [`DiscoveryMaliciousBehaviorKind`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::MaliciousWireEndpoints,
        Self::ConflictingObjectRoot,
        Self::SpoofedSourceAttribution,
        Self::MismatchedBatchOutputForm,
        Self::OversizedCandidateBatch,
        Self::MalformedCandidateEncoding,
    ];

    /// Total canonical lowercase snake-case spelling for this malicious-behavior kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MaliciousWireEndpoints => "malicious_wire_endpoints",
            Self::ConflictingObjectRoot => "conflicting_object_root",
            Self::SpoofedSourceAttribution => "spoofed_source_attribution",
            Self::MismatchedBatchOutputForm => "mismatched_batch_output_form",
            Self::OversizedCandidateBatch => "oversized_candidate_batch",
            Self::MalformedCandidateEncoding => "malformed_candidate_encoding",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`, with `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MaliciousWireEndpoints => 1_u8,
            Self::ConflictingObjectRoot => 2_u8,
            Self::SpoofedSourceAttribution => 3_u8,
            Self::MismatchedBatchOutputForm => 4_u8,
            Self::OversizedCandidateBatch => 5_u8,
            Self::MalformedCandidateEncoding => 6_u8,
        }
    }

    /// Admits a boundary spelling into [`DiscoveryMaliciousBehaviorKind`].
    pub fn try_from_name(name: &str) -> DiscoveryMaliciousBehaviorKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(DiscoveryPortSubstituteError::UnknownIdentifierName {
            domain: DiscoveryPortSubstituteDomain::MaliciousKind,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero boundary `u8` wire code into [`DiscoveryMaliciousBehaviorKind`].
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> DiscoveryMaliciousBehaviorKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::MaliciousWireEndpoints),
            2_u8 => Ok(Self::ConflictingObjectRoot),
            3_u8 => Ok(Self::SpoofedSourceAttribution),
            4_u8 => Ok(Self::MismatchedBatchOutputForm),
            5_u8 => Ok(Self::OversizedCandidateBatch),
            6_u8 => Ok(Self::MalformedCandidateEncoding),
            _ => Err(DiscoveryPortSubstituteError::UnknownWireCode {
                domain: DiscoveryPortSubstituteDomain::MaliciousKind,
                wire_code,
            }),
        }
    }
}

impl Display for DiscoveryMaliciousBehaviorKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for DiscoveryMaliciousBehaviorKind {
    type Error = DiscoveryPortSubstituteError;

    fn try_from(value: &str) -> DiscoveryMaliciousBehaviorKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DiscoveryMaliciousBehaviorKind {
    type Error = DiscoveryPortSubstituteError;

    fn try_from(value: u8) -> DiscoveryMaliciousBehaviorKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DiscoveryPortContractCheck {
    /// Complete ordered array of all `5` closed [`DiscoveryPortContractCheck`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::ProducerConformance,
        Self::ConsumerAndBoundaryRefusals,
        Self::EmptySwarmAndStatefulAnnouncement,
        Self::OuterEdgeFaultAttribution,
        Self::NonAuthoritativeSiblingResilience,
    ];

    /// Total canonical lowercase snake-case spelling for this port-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerConformance => "producer_conformance",
            Self::ConsumerAndBoundaryRefusals => "consumer_and_boundary_refusals",
            Self::EmptySwarmAndStatefulAnnouncement => "empty_swarm_and_stateful_announcement",
            Self::OuterEdgeFaultAttribution => "outer_edge_fault_attribution",
            Self::NonAuthoritativeSiblingResilience => "non_authoritative_sibling_resilience",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`, with `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ProducerConformance => 1_u8,
            Self::ConsumerAndBoundaryRefusals => 2_u8,
            Self::EmptySwarmAndStatefulAnnouncement => 3_u8,
            Self::OuterEdgeFaultAttribution => 4_u8,
            Self::NonAuthoritativeSiblingResilience => 5_u8,
        }
    }

    /// Admits a boundary spelling into [`DiscoveryPortContractCheck`].
    pub fn try_from_name(name: &str) -> DiscoveryPortContractCheckAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(DiscoveryPortSubstituteError::UnknownIdentifierName {
            domain: DiscoveryPortSubstituteDomain::PortContractCheck,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero boundary `u8` wire code into [`DiscoveryPortContractCheck`].
    pub const fn try_from_wire_code(wire_code: u8) -> DiscoveryPortContractCheckAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ProducerConformance),
            2_u8 => Ok(Self::ConsumerAndBoundaryRefusals),
            3_u8 => Ok(Self::EmptySwarmAndStatefulAnnouncement),
            4_u8 => Ok(Self::OuterEdgeFaultAttribution),
            5_u8 => Ok(Self::NonAuthoritativeSiblingResilience),
            _ => Err(DiscoveryPortSubstituteError::UnknownWireCode {
                domain: DiscoveryPortSubstituteDomain::PortContractCheck,
                wire_code,
            }),
        }
    }
}

impl Display for DiscoveryPortContractCheck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for DiscoveryPortContractCheck {
    type Error = DiscoveryPortSubstituteError;

    fn try_from(value: &str) -> DiscoveryPortContractCheckAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DiscoveryPortContractCheck {
    type Error = DiscoveryPortSubstituteError;

    fn try_from(value: u8) -> DiscoveryPortContractCheckAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DiscoveryMaliciousBehavior {
    /// Projects this parameterized malicious behavior onto its closed [`DiscoveryMaliciousBehaviorKind`].
    #[must_use]
    pub const fn kind(&self) -> DiscoveryMaliciousBehaviorKind {
        match self {
            Self::MaliciousWireEndpoints { .. } => {
                DiscoveryMaliciousBehaviorKind::MaliciousWireEndpoints
            }
            Self::ConflictingObjectRoot { .. } => {
                DiscoveryMaliciousBehaviorKind::ConflictingObjectRoot
            }
            Self::SpoofedSourceAttribution { .. } => {
                DiscoveryMaliciousBehaviorKind::SpoofedSourceAttribution
            }
            Self::MismatchedBatchOutputForm { .. } => {
                DiscoveryMaliciousBehaviorKind::MismatchedBatchOutputForm
            }
            Self::OversizedCandidateBatch { .. } => {
                DiscoveryMaliciousBehaviorKind::OversizedCandidateBatch
            }
            Self::MalformedCandidateEncoding { .. } => {
                DiscoveryMaliciousBehaviorKind::MalformedCandidateEncoding
            }
        }
    }
}

impl DiscoverySubstituteServiceState {
    /// Projects this active service state onto its closed [`DiscoverySubstituteServiceMode`].
    #[must_use]
    pub const fn mode(&self) -> DiscoverySubstituteServiceMode {
        match self {
            Self::Available => DiscoverySubstituteServiceMode::Available,
            Self::OuterEdgeFault(_) => DiscoverySubstituteServiceMode::OuterEdgeFault,
            Self::Malicious(_) => DiscoverySubstituteServiceMode::MaliciousBehavior,
        }
    }
}
