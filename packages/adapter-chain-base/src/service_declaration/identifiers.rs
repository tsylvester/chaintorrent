//! Closed-set identifier spellings, wire codes, boundary admissions, error formatting, and descriptor-only `Debug` for [`super`].

use std::fmt;

use super::interface::{
    BaseCapabilityCheckKind, BaseCapabilityCheckKindAdmissionReturn, BaseEndpointProbeFailureKind,
    BaseEndpointProbeFailureKindAdmissionReturn, BaseProbeDomain, BaseProbeDomainAdmissionError,
    BaseProbeDomainAdmissionReturn, BaseServiceDeclarationDeps,
};

impl BaseProbeDomain {
    /// All closed variants in strictly ascending derived [`Ord`] and nonzero wire-code order.
    pub const ALL: [Self; 3] = [Self::Domain, Self::ProbeFailure, Self::CapabilityCheck];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ProbeFailure => "probe_failure",
            Self::CapabilityCheck => "capability_check",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::ProbeFailure => 2_u8,
            Self::CapabilityCheck => 3_u8,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> BaseProbeDomainAdmissionReturn {
        match name {
            "domain" => Ok(Self::Domain),
            "probe_failure" => Ok(Self::ProbeFailure),
            "capability_check" => Ok(Self::CapabilityCheck),
            _ => Err(BaseProbeDomainAdmissionError::UnknownName {
                domain: Self::Domain,
            }),
        }
    }

    /// Boundary wire-code admission failing closed on reserved `0_u8` or unknown codes.
    pub const fn try_from_wire_code(wire_code: u8) -> BaseProbeDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::ProbeFailure),
            3_u8 => Ok(Self::CapabilityCheck),
            _ => Err(BaseProbeDomainAdmissionError::UnrecognizedWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseProbeDomain {
    type Error = BaseProbeDomainAdmissionError;

    fn try_from(value: &str) -> BaseProbeDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseProbeDomain {
    type Error = BaseProbeDomainAdmissionError;

    fn try_from(value: u8) -> BaseProbeDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseEndpointProbeFailureKind {
    /// All closed variants in strictly ascending derived [`Ord`] and nonzero wire-code order.
    pub const ALL: [Self; 5] = [
        Self::Unreachable,
        Self::DeadlineElapsed,
        Self::TlsRejected,
        Self::MalformedPayload,
        Self::MissingContractCode,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::DeadlineElapsed => "deadline_elapsed",
            Self::TlsRejected => "tls_rejected",
            Self::MalformedPayload => "malformed_payload",
            Self::MissingContractCode => "missing_contract_code",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Unreachable => 1_u8,
            Self::DeadlineElapsed => 2_u8,
            Self::TlsRejected => 3_u8,
            Self::MalformedPayload => 4_u8,
            Self::MissingContractCode => 5_u8,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> BaseEndpointProbeFailureKindAdmissionReturn {
        match name {
            "unreachable" => Ok(Self::Unreachable),
            "deadline_elapsed" => Ok(Self::DeadlineElapsed),
            "tls_rejected" => Ok(Self::TlsRejected),
            "malformed_payload" => Ok(Self::MalformedPayload),
            "missing_contract_code" => Ok(Self::MissingContractCode),
            _ => Err(BaseProbeDomainAdmissionError::UnknownName {
                domain: BaseProbeDomain::ProbeFailure,
            }),
        }
    }

    /// Boundary wire-code admission failing closed on reserved `0_u8` or unknown codes.
    pub const fn try_from_wire_code(wire_code: u8) -> BaseEndpointProbeFailureKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Unreachable),
            2_u8 => Ok(Self::DeadlineElapsed),
            3_u8 => Ok(Self::TlsRejected),
            4_u8 => Ok(Self::MalformedPayload),
            5_u8 => Ok(Self::MissingContractCode),
            _ => Err(BaseProbeDomainAdmissionError::UnrecognizedWireCode {
                domain: BaseProbeDomain::ProbeFailure,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseEndpointProbeFailureKind {
    type Error = BaseProbeDomainAdmissionError;

    fn try_from(value: &str) -> BaseEndpointProbeFailureKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseEndpointProbeFailureKind {
    type Error = BaseProbeDomainAdmissionError;

    fn try_from(value: u8) -> BaseEndpointProbeFailureKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseCapabilityCheckKind {
    /// All closed variants in strictly ascending derived [`Ord`] and nonzero wire-code order.
    pub const ALL: [Self; 9] = [
        Self::PricingPolicy,
        Self::ContentTerms,
        Self::PqKeyAnchor,
        Self::Rip7212Precompile,
        Self::DeliveryGuard,
        Self::UnboundedSupply,
        Self::StateLockedDeploymentId,
        Self::DeclaredFormsNonEmpty,
        Self::MinimumSettlementTier,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PricingPolicy => "pricing_policy",
            Self::ContentTerms => "content_terms",
            Self::PqKeyAnchor => "pq_key_anchor",
            Self::Rip7212Precompile => "rip7212_precompile",
            Self::DeliveryGuard => "delivery_guard",
            Self::UnboundedSupply => "unbounded_supply",
            Self::StateLockedDeploymentId => "state_locked_deployment_id",
            Self::DeclaredFormsNonEmpty => "declared_forms_non_empty",
            Self::MinimumSettlementTier => "minimum_settlement_tier",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=9_u8`; `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PricingPolicy => 1_u8,
            Self::ContentTerms => 2_u8,
            Self::PqKeyAnchor => 3_u8,
            Self::Rip7212Precompile => 4_u8,
            Self::DeliveryGuard => 5_u8,
            Self::UnboundedSupply => 6_u8,
            Self::StateLockedDeploymentId => 7_u8,
            Self::DeclaredFormsNonEmpty => 8_u8,
            Self::MinimumSettlementTier => 9_u8,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> BaseCapabilityCheckKindAdmissionReturn {
        match name {
            "pricing_policy" => Ok(Self::PricingPolicy),
            "content_terms" => Ok(Self::ContentTerms),
            "pq_key_anchor" => Ok(Self::PqKeyAnchor),
            "rip7212_precompile" => Ok(Self::Rip7212Precompile),
            "delivery_guard" => Ok(Self::DeliveryGuard),
            "unbounded_supply" => Ok(Self::UnboundedSupply),
            "state_locked_deployment_id" => Ok(Self::StateLockedDeploymentId),
            "declared_forms_non_empty" => Ok(Self::DeclaredFormsNonEmpty),
            "minimum_settlement_tier" => Ok(Self::MinimumSettlementTier),
            _ => Err(BaseProbeDomainAdmissionError::UnknownName {
                domain: BaseProbeDomain::CapabilityCheck,
            }),
        }
    }

    /// Boundary wire-code admission failing closed on reserved `0_u8` or unknown codes.
    pub const fn try_from_wire_code(wire_code: u8) -> BaseCapabilityCheckKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::PricingPolicy),
            2_u8 => Ok(Self::ContentTerms),
            3_u8 => Ok(Self::PqKeyAnchor),
            4_u8 => Ok(Self::Rip7212Precompile),
            5_u8 => Ok(Self::DeliveryGuard),
            6_u8 => Ok(Self::UnboundedSupply),
            7_u8 => Ok(Self::StateLockedDeploymentId),
            8_u8 => Ok(Self::DeclaredFormsNonEmpty),
            9_u8 => Ok(Self::MinimumSettlementTier),
            _ => Err(BaseProbeDomainAdmissionError::UnrecognizedWireCode {
                domain: BaseProbeDomain::CapabilityCheck,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for BaseCapabilityCheckKind {
    type Error = BaseProbeDomainAdmissionError;

    fn try_from(value: &str) -> BaseCapabilityCheckKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseCapabilityCheckKind {
    type Error = BaseProbeDomainAdmissionError;

    fn try_from(value: u8) -> BaseCapabilityCheckKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl fmt::Display for BaseProbeDomainAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownName { domain } => {
                write!(f, "unknown identifier name in domain {}", domain.name())
            }
            Self::UnrecognizedWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} in domain {}",
                domain.name()
            ),
            Self::InvalidHttpStatusCode { status_code } => {
                write!(f, "invalid HTTP status code {status_code}")
            }
        }
    }
}

impl std::error::Error for BaseProbeDomainAdmissionError {}

impl fmt::Debug for BaseServiceDeclarationDeps<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BaseServiceDeclarationDeps")
            .field("probe_port", &"dyn IBaseCapabilityProbePort")
            .finish()
    }
}
