//! Closed identifier projections, boundary admissions, secret-free `Debug`, and [`TransportContractViolation`] `Display` and `std::error::Error` implementations for [`super`].

use std::fmt::{Debug, Display, Formatter};

use super::interface_contract::{
    RunTransportConsumerContractDeps, RunTransportProducerContractDeps, TransportContractDomain,
    TransportContractDomainAdmissionReturn, TransportContractPhase,
    TransportContractPhaseAdmissionReturn, TransportContractViolation,
};

impl TransportContractDomain {
    /// Complete ordered array of all closed [`TransportContractDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Domain, Self::ContractPhase];

    /// Projects the canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ContractPhase => "contract_phase",
        }
    }

    /// Projects the distinct nonzero `u8` wire code (`1_u8..=2_u8`, `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::ContractPhase => 2_u8,
        }
    }

    /// Admits a boundary spelling by total scan across [`Self::ALL`], failing closed on unrecognized text.
    pub fn try_from_name(name: &str) -> TransportContractDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(TransportContractViolation::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code by total scan across [`Self::ALL`], failing closed on `0_u8` or out-of-range codes.
    pub const fn try_from_wire_code(wire_code: u8) -> TransportContractDomainAdmissionReturn {
        let mut idx: usize = 0;
        while idx < Self::ALL.len() {
            let candidate = Self::ALL[idx];
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
            let Some(next_idx) = idx.checked_add(1) else {
                break;
            };
            idx = next_idx;
        }
        Err(TransportContractViolation::UnknownWireCode {
            domain: Self::Domain,
            wire_code,
        })
    }
}

impl TryFrom<&str> for TransportContractDomain {
    type Error = TransportContractViolation;

    fn try_from(value: &str) -> TransportContractDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for TransportContractDomain {
    type Error = TransportContractViolation;

    fn try_from(value: u8) -> TransportContractDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TransportContractPhase {
    /// Complete ordered array of all closed [`TransportContractPhase`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 9] = [
        Self::PreRunAcceptance,
        Self::FixturePreparation,
        Self::ProducerDispatch,
        Self::ProducerOutputConformance,
        Self::ConsumerAcceptedDispatch,
        Self::ConsumerFingerprintDeterminism,
        Self::ConsumerUnacceptedFormRefusal,
        Self::ConsumerOutOfBoundsRefusal,
        Self::ConsumerMalformedPayloadRefusal,
    ];

    /// Projects the canonical lowercase snake-case spelling for this closed contract phase identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreRunAcceptance => "pre_run_acceptance",
            Self::FixturePreparation => "fixture_preparation",
            Self::ProducerDispatch => "producer_dispatch",
            Self::ProducerOutputConformance => "producer_output_conformance",
            Self::ConsumerAcceptedDispatch => "consumer_accepted_dispatch",
            Self::ConsumerFingerprintDeterminism => "consumer_fingerprint_determinism",
            Self::ConsumerUnacceptedFormRefusal => "consumer_unaccepted_form_refusal",
            Self::ConsumerOutOfBoundsRefusal => "consumer_out_of_bounds_refusal",
            Self::ConsumerMalformedPayloadRefusal => "consumer_malformed_payload_refusal",
        }
    }

    /// Projects the distinct nonzero `u8` wire code (`1_u8..=9_u8`, `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PreRunAcceptance => 1_u8,
            Self::FixturePreparation => 2_u8,
            Self::ProducerDispatch => 3_u8,
            Self::ProducerOutputConformance => 4_u8,
            Self::ConsumerAcceptedDispatch => 5_u8,
            Self::ConsumerFingerprintDeterminism => 6_u8,
            Self::ConsumerUnacceptedFormRefusal => 7_u8,
            Self::ConsumerOutOfBoundsRefusal => 8_u8,
            Self::ConsumerMalformedPayloadRefusal => 9_u8,
        }
    }

    /// Admits a boundary spelling by total scan across [`Self::ALL`], failing closed on unrecognized text.
    pub fn try_from_name(name: &str) -> TransportContractPhaseAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(TransportContractViolation::UnknownIdentifierName {
            domain: TransportContractDomain::ContractPhase,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code by total scan across [`Self::ALL`], failing closed on `0_u8` or out-of-range codes.
    pub const fn try_from_wire_code(wire_code: u8) -> TransportContractPhaseAdmissionReturn {
        let mut idx: usize = 0;
        while idx < Self::ALL.len() {
            let candidate = Self::ALL[idx];
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
            let Some(next_idx) = idx.checked_add(1) else {
                break;
            };
            idx = next_idx;
        }
        Err(TransportContractViolation::UnknownWireCode {
            domain: TransportContractDomain::ContractPhase,
            wire_code,
        })
    }
}

impl TryFrom<&str> for TransportContractPhase {
    type Error = TransportContractViolation;

    fn try_from(value: &str) -> TransportContractPhaseAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for TransportContractPhase {
    type Error = TransportContractViolation;

    fn try_from(value: u8) -> TransportContractPhaseAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl Debug for RunTransportProducerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunTransportProducerContractDeps")
            .field("call_deps", &self.call_deps)
            .field("peer_seed_port", &self.peer_seed_port.is_some())
            .finish()
    }
}

impl Debug for RunTransportConsumerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunTransportConsumerContractDeps")
            .field("call_deps", &self.call_deps)
            .field("peer_seed_port", &self.peer_seed_port.is_some())
            .finish()
    }
}

impl Display for TransportContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} contract identifier spelling ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized {} contract wire code {wire_code}",
                domain.name()
            ),
            Self::DeclarationIdentifierMismatch {
                expected_identifier,
                declared_identifier,
            } => write!(
                f,
                "contract declaration identifier mismatch (expected {}, declared {})",
                expected_identifier.name(),
                declared_identifier.name()
            ),
            Self::ZeroSamplesPerFormConfigured { identifier } => write!(
                f,
                "zero samples_per_form configured for transport member {}",
                identifier.name()
            ),
            Self::NoAdmittedStageForms { identifier } => write!(
                f,
                "zero admitted stage configurations for transport member {}",
                identifier.name()
            ),
            Self::AdmittedFormRejectedByAcceptance {
                phase,
                stage_plan_params,
                refusal,
            } => write!(
                f,
                "admitted {} stage form rejected during {}: {refusal}",
                stage_plan_params.operation_kind().name(),
                phase.name()
            ),
            Self::UnacceptedCompositionPermitted {
                phase,
                identifier,
                accepted,
            } => write!(
                f,
                "unaccepted {} composition permitted during {} for {}",
                accepted.operation_kind.name(),
                phase.name(),
                identifier.name()
            ),
            Self::AcceptedDispatchFailed {
                phase,
                stage_plan_params,
                error,
            } => write!(
                f,
                "accepted {} dispatch failed during {}: {error}",
                stage_plan_params.operation_kind().name(),
                phase.name()
            ),
            Self::EmittedOutputFormDisagreement {
                phase,
                expected_form,
                actual_form,
            } => write!(
                f,
                "emitted output form disagreement during {} (expected {}, actual {})",
                phase.name(),
                expected_form.operation_kind().name(),
                actual_form.operation_kind().name()
            ),
            Self::OutputConformanceRejected {
                phase,
                output_form,
                error,
            } => write!(
                f,
                "emitted {} output conformance rejected during {}: {error}",
                output_form.operation_kind().name(),
                phase.name()
            ),
            Self::InvalidPayloadAcceptedByPort {
                phase,
                stage_plan_params,
                output_form,
            } => write!(
                f,
                "invalid {} payload accepted during {} emitting {}",
                stage_plan_params.operation_kind().name(),
                phase.name(),
                output_form.operation_kind().name()
            ),
            Self::WrongRefusalDisposition {
                phase,
                expected_disposition,
                actual_disposition,
                error,
            } => write!(
                f,
                "wrong refusal disposition during {} (expected {}, actual {}): {error}",
                phase.name(),
                expected_disposition.name(),
                actual_disposition.name()
            ),
            Self::FingerprintComputationFailed { identifier, error } => write!(
                f,
                "envelope fingerprint computation failed for {}: {error}",
                identifier.name()
            ),
            Self::NonDeterministicEnvelopeFingerprint { identifier, .. } => write!(
                f,
                "non-deterministic envelope fingerprint observed for {}",
                identifier.name()
            ),
            Self::CollidingFingerprintsAcrossPayloads { identifier, .. } => write!(
                f,
                "colliding envelope fingerprints across distinct payloads for {}",
                identifier.name()
            ),
            Self::CheckedCounterOverflow { phase } => {
                write!(
                    f,
                    "checked contract counter overflow during {}",
                    phase.name()
                )
            }
        }
    }
}

impl std::error::Error for TransportContractViolation {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AdmittedFormRejectedByAcceptance { refusal, .. } => Some(refusal.as_ref()),
            Self::AcceptedDispatchFailed { error, .. }
            | Self::WrongRefusalDisposition { error, .. } => Some(error.as_ref()),
            Self::OutputConformanceRejected { error, .. }
            | Self::FingerprintComputationFailed { error, .. } => Some(error.as_ref()),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::DeclarationIdentifierMismatch { .. }
            | Self::ZeroSamplesPerFormConfigured { .. }
            | Self::NoAdmittedStageForms { .. }
            | Self::UnacceptedCompositionPermitted { .. }
            | Self::EmittedOutputFormDisagreement { .. }
            | Self::InvalidPayloadAcceptedByPort { .. }
            | Self::NonDeterministicEnvelopeFingerprint { .. }
            | Self::CollidingFingerprintsAcrossPayloads { .. }
            | Self::CheckedCounterOverflow { .. } => None,
        }
    }
}
