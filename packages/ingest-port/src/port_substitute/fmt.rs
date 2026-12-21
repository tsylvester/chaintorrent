//! Canonical closed-set `ALL` arrays and `.name()` spellings, manual secret-free `Debug` implementations, and `Display` / `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    InMemoryIngestPortSubstitute, IngestPortContractCheck, IngestPortContractDeps,
    IngestPortContractError, IngestSubstituteError, IngestUpstreamFaultScenario,
};

impl IngestUpstreamFaultScenario {
    /// Complete closed set of upstream fault scenarios in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 7] = [
        Self::TransientRecoveryWithinBudget,
        Self::PersistentOutageExhausted,
        Self::MutableUpstreamHeaders,
        Self::TruncatedTarballStream,
        Self::OversizedTarballPayload,
        Self::CorruptedTarballCommitment,
        Self::OpaqueTransportMemberFault,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this upstream fault scenario.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TransientRecoveryWithinBudget => "transient_recovery_within_budget",
            Self::PersistentOutageExhausted => "persistent_outage_exhausted",
            Self::MutableUpstreamHeaders => "mutable_upstream_headers",
            Self::TruncatedTarballStream => "truncated_tarball_stream",
            Self::OversizedTarballPayload => "oversized_tarball_payload",
            Self::CorruptedTarballCommitment => "corrupted_tarball_commitment",
            Self::OpaqueTransportMemberFault => "opaque_transport_member_fault",
        }
    }
}

impl IngestPortContractCheck {
    /// Complete closed set of port-contract verification checks in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 12] = [
        Self::ProducerAndConsumerContracts,
        Self::FamilyCallEntrypointDispatch,
        Self::VerifiedImmutableTarballFetch,
        Self::UpstreamAbsenceNotFound,
        Self::TransientRetryAndOutageExhaustion,
        Self::TarballMutabilityAndByteBounds,
        Self::CorruptedTarballRootRefusal,
        Self::VerifiedP256AndP384Attestations,
        Self::AttestationPolicyAndKeyWindow,
        Self::ForgedOrMismatchedPreimageSignature,
        Self::EscrowCoexistenceAndDeadRootIsolation,
        Self::OpaqueMemberSourcePreservation,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this port-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerAndConsumerContracts => "producer_and_consumer_contracts",
            Self::FamilyCallEntrypointDispatch => "family_call_entrypoint_dispatch",
            Self::VerifiedImmutableTarballFetch => "verified_immutable_tarball_fetch",
            Self::UpstreamAbsenceNotFound => "upstream_absence_not_found",
            Self::TransientRetryAndOutageExhaustion => "transient_retry_and_outage_exhaustion",
            Self::TarballMutabilityAndByteBounds => "tarball_mutability_and_byte_bounds",
            Self::CorruptedTarballRootRefusal => "corrupted_tarball_root_refusal",
            Self::VerifiedP256AndP384Attestations => "verified_p256_and_p384_attestations",
            Self::AttestationPolicyAndKeyWindow => "attestation_policy_and_key_window",
            Self::ForgedOrMismatchedPreimageSignature => "forged_or_mismatched_preimage_signature",
            Self::EscrowCoexistenceAndDeadRootIsolation => {
                "escrow_coexistence_and_dead_root_isolation"
            }
            Self::OpaqueMemberSourcePreservation => "opaque_member_source_preservation",
        }
    }
}

impl Debug for InMemoryIngestPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryIngestPortSubstitute")
            .field("identifier", &self.declaration.identifier().name())
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl Debug for IngestPortContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let fault_scenarios: Vec<&'static str> = self
            .fault_members
            .keys()
            .map(|scenario| scenario.name())
            .collect();
        f.debug_struct("IngestPortContractDeps")
            .field("operational_member", &"<dyn IIngestPort>")
            .field("fault_scenarios", &fault_scenarios)
            .finish()
    }
}

impl Display for IngestSubstituteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidDeclaration(refusal) => {
                write!(
                    f,
                    "ingest substitute declaration failed composition admission: {refusal}"
                )
            }
            Self::DuplicateHostedTarballAlias { duplicate_index } => {
                write!(
                    f,
                    "ingest substitute refused duplicate hosted tarball alias at index {duplicate_index}"
                )
            }
            Self::HostedTarballNamespaceMismatch { fixture_index } => {
                write!(
                    f,
                    "ingest substitute refused hosted tarball namespace mismatch at index {fixture_index}"
                )
            }
            Self::DeclarationEncoding(error) => {
                write!(
                    f,
                    "ingest substitute hosted tarball or budget encoding failed: {error}"
                )
            }
            Self::AllZeroSourceKeyIdentifier => {
                write!(
                    f,
                    "ingest substitute refused all-zero 64-byte source key identifier"
                )
            }
        }
    }
}

impl Error for IngestSubstituteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidDeclaration(inner) => Some(inner),
            Self::DeclarationEncoding(inner) => Some(inner),
            Self::DuplicateHostedTarballAlias { .. }
            | Self::HostedTarballNamespaceMismatch { .. }
            | Self::AllZeroSourceKeyIdentifier => None,
        }
    }
}

impl Display for IngestPortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingFaultScenarioMember { scenario } => {
                write!(
                    f,
                    "ingest port contract missing fault member for scenario {}",
                    scenario.name()
                )
            }
            Self::EmptyVerificationCorpus { missing_operation } => {
                write!(
                    f,
                    "ingest port contract seed corpus missing required coverage for operation {}",
                    missing_operation.name()
                )
            }
            Self::CorpusProductConstruction(error) => {
                write!(
                    f,
                    "ingest port contract verification corpus product encoding failed: {error}"
                )
            }
            Self::ProducerContract(error) => {
                write!(f, "ingest port contract producer check failed: {error}")
            }
            Self::ConsumerContract(error) => {
                write!(f, "ingest port contract consumer check failed: {error}")
            }
            Self::UnexpectedInvocationFailure {
                check,
                operation_kind,
                error,
            } => {
                write!(
                    f,
                    "ingest port contract check {} failed unexpectedly during {}: {error}",
                    check.name(),
                    operation_kind.name()
                )
            }
            Self::ExpectedRefusalAdmitted {
                check,
                operation_kind,
                output_slot,
            } => {
                write!(
                    f,
                    "ingest port contract check {} erroneously admitted {} returning output slot {}",
                    check.name(),
                    operation_kind.name(),
                    output_slot.name()
                )
            }
            Self::WrongFailureClassification {
                check,
                expected_disposition,
                actual_disposition,
                error,
            } => {
                write!(
                    f,
                    "ingest port contract check {} expected disposition {} but observed {}: {error}",
                    check.name(),
                    expected_disposition.name(),
                    actual_disposition.name()
                )
            }
            Self::OutputConformanceViolation {
                check,
                operation_kind,
            } => {
                write!(
                    f,
                    "ingest port contract check {} detected output conformance violation for {}",
                    check.name(),
                    operation_kind.name()
                )
            }
        }
    }
}

impl Error for IngestPortContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CorpusProductConstruction(inner) => Some(inner),
            Self::ProducerContract(inner) => Some(inner),
            Self::ConsumerContract(inner) => Some(inner),
            Self::UnexpectedInvocationFailure { error, .. }
            | Self::WrongFailureClassification { error, .. } => Some(error.as_ref()),
            Self::MissingFaultScenarioMember { .. }
            | Self::EmptyVerificationCorpus { .. }
            | Self::ExpectedRefusalAdmitted { .. }
            | Self::OutputConformanceViolation { .. } => None,
        }
    }
}
