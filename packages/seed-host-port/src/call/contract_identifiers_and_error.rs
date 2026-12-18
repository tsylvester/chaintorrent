//! Closed-set identifier metadata, boundary admissions, [`super::SeedHostContractError`] formatting and `Error::source`, and [`super::SeedHostContractRunnerDeps`] `Debug` implementation for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::acceptance::SeedHostCompositionRefusal;
use crate::declaration::SeedHostDeclarationError;
use crate::error::SeedHostBoundaryError;

use super::interface::{
    ReadHarnessDeclarationParams, ReadHarnessDeclarationPayload, SeedHostContractCheckKind,
    SeedHostContractCheckKindAdmissionReturn, SeedHostContractDomain,
    SeedHostContractDomainAdmissionReturn, SeedHostContractEntryMode,
    SeedHostContractEntryModeAdmissionReturn, SeedHostContractError, SeedHostContractRunnerDeps,
};

fn admit_contract_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: SeedHostContractDomain,
    candidate: &str,
) -> Result<T, SeedHostContractError> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(SeedHostContractError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_contract_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: SeedHostContractDomain,
    wire_code: u8,
) -> Result<T, SeedHostContractError> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(SeedHostContractError::UnknownWireCode { domain, wire_code })
}

impl SeedHostContractDomain {
    /// Complete ordered array of all three closed [`SeedHostContractDomain`] variants (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [Self::Domain, Self::EntryMode, Self::CheckKind];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::EntryMode => "entry_mode",
            Self::CheckKind => "check_kind",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`), reserving `0_u8` outside `Self::ALL`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::EntryMode => 2_u8,
            Self::CheckKind => 3_u8,
        }
    }

    /// Admits boundary text into its owning [`SeedHostContractDomain`] variant.
    pub fn try_from_name(name: &str) -> SeedHostContractDomainAdmissionReturn {
        admit_contract_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Admits a boundary `u8` wire code into its owning [`SeedHostContractDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SeedHostContractDomainAdmissionReturn {
        admit_contract_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl Display for SeedHostContractDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SeedHostContractDomain {
    type Error = SeedHostContractError;

    fn try_from(value: &str) -> SeedHostContractDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SeedHostContractDomain {
    type Error = SeedHostContractError;

    fn try_from(value: u8) -> SeedHostContractDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SeedHostContractEntryMode {
    /// Complete ordered array of all two closed [`SeedHostContractEntryMode`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::FamilyCall, Self::DirectPort];

    /// Total canonical lowercase snake-case spelling for this entry mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FamilyCall => "family_call",
            Self::DirectPort => "direct_port",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`), reserving `0_u8` outside `Self::ALL`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FamilyCall => 1_u8,
            Self::DirectPort => 2_u8,
        }
    }

    /// Admits boundary text into its owning [`SeedHostContractEntryMode`] variant.
    pub fn try_from_name(name: &str) -> SeedHostContractEntryModeAdmissionReturn {
        admit_contract_name(
            &Self::ALL,
            Self::name,
            SeedHostContractDomain::EntryMode,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`SeedHostContractEntryMode`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SeedHostContractEntryModeAdmissionReturn {
        admit_contract_wire_code(
            &Self::ALL,
            Self::wire_code,
            SeedHostContractDomain::EntryMode,
            wire_code,
        )
    }
}

impl Display for SeedHostContractEntryMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SeedHostContractEntryMode {
    type Error = SeedHostContractError;

    fn try_from(value: &str) -> SeedHostContractEntryModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SeedHostContractEntryMode {
    type Error = SeedHostContractError;

    fn try_from(value: u8) -> SeedHostContractEntryModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SeedHostContractCheckKind {
    /// Complete ordered array of all seven closed [`SeedHostContractCheckKind`] variants (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::AcceptedFreshOutputConformance,
        Self::IdempotentReplayAndResume,
        Self::StatefulCustodyLifecycle,
        Self::UnselectedMemberTicketRecovery,
        Self::UnacceptedDescriptorOrScopeRefused,
        Self::DeclaredBoundEdgeEnforcement,
        Self::MalformedEncodingValueRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this contract check kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFreshOutputConformance => "accepted_fresh_output_conformance",
            Self::IdempotentReplayAndResume => "idempotent_replay_and_resume",
            Self::StatefulCustodyLifecycle => "stateful_custody_lifecycle",
            Self::UnselectedMemberTicketRecovery => "unselected_member_ticket_recovery",
            Self::UnacceptedDescriptorOrScopeRefused => "unaccepted_descriptor_or_scope_refused",
            Self::DeclaredBoundEdgeEnforcement => "declared_bound_edge_enforcement",
            Self::MalformedEncodingValueRefusal => "malformed_encoding_value_refusal",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`), reserving `0_u8` outside `Self::ALL`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AcceptedFreshOutputConformance => 1_u8,
            Self::IdempotentReplayAndResume => 2_u8,
            Self::StatefulCustodyLifecycle => 3_u8,
            Self::UnselectedMemberTicketRecovery => 4_u8,
            Self::UnacceptedDescriptorOrScopeRefused => 5_u8,
            Self::DeclaredBoundEdgeEnforcement => 6_u8,
            Self::MalformedEncodingValueRefusal => 7_u8,
        }
    }

    /// Admits boundary text into its owning [`SeedHostContractCheckKind`] variant.
    pub fn try_from_name(name: &str) -> SeedHostContractCheckKindAdmissionReturn {
        admit_contract_name(
            &Self::ALL,
            Self::name,
            SeedHostContractDomain::CheckKind,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`SeedHostContractCheckKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SeedHostContractCheckKindAdmissionReturn {
        admit_contract_wire_code(
            &Self::ALL,
            Self::wire_code,
            SeedHostContractDomain::CheckKind,
            wire_code,
        )
    }
}

impl Display for SeedHostContractCheckKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SeedHostContractCheckKind {
    type Error = SeedHostContractError;

    fn try_from(value: &str) -> SeedHostContractCheckKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SeedHostContractCheckKind {
    type Error = SeedHostContractError;

    fn try_from(value: u8) -> SeedHostContractCheckKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl From<SeedHostDeclarationError> for SeedHostContractError {
    fn from(error: SeedHostDeclarationError) -> Self {
        Self::Declaration(error)
    }
}

impl From<SeedHostCompositionRefusal> for SeedHostContractError {
    fn from(error: SeedHostCompositionRefusal) -> Self {
        Self::Composition(error)
    }
}

impl From<SeedHostBoundaryError> for SeedHostContractError {
    fn from(error: SeedHostBoundaryError) -> Self {
        Self::Boundary(error)
    }
}

impl Display for SeedHostContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized seed-host contract {} identifier name {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized seed-host contract {} wire code {}",
                domain.name(),
                wire_code
            ),
            Self::EmptyEntryModes => {
                f.write_str("seed-host contract runner requires at least one entry mode")
            }
            Self::ZeroProptestCases => {
                f.write_str("seed-host contract runner requires proptest_cases >= 1")
            }
            Self::Declaration(inner) => write!(f, "seed-host contract declaration error: {inner}"),
            Self::Composition(inner) => {
                write!(f, "seed-host contract composition refusal: {inner}")
            }
            Self::Boundary(inner) => write!(f, "seed-host contract boundary error: {inner}"),
            Self::HarnessSetup { detail } => {
                write!(f, "seed-host contract harness setup failed: {detail}")
            }
            Self::UnexpectedCallRefusal {
                entry_mode,
                check_kind,
                operation,
                disposition,
                cause_kind,
                detail,
            } => write!(
                f,
                "unexpected call refusal ({}, {}, {}, {}, {}): {}",
                entry_mode.name(),
                check_kind.name(),
                operation.name(),
                disposition.name(),
                cause_kind.name(),
                detail
            ),
            Self::ExpectedValueRefusalMissing {
                entry_mode,
                check_kind,
                operation,
                detail,
            } => write!(
                f,
                "missing expected value refusal ({}, {}, {}): {}",
                entry_mode.name(),
                check_kind.name(),
                operation.name(),
                detail
            ),
            Self::UnexpectedErrorDisposition {
                entry_mode,
                check_kind,
                operation,
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "unexpected error disposition ({}, {}, {}): expected {}, got {}",
                entry_mode.name(),
                check_kind.name(),
                operation.name(),
                expected_disposition.name(),
                actual_disposition.name()
            ),
            Self::UnexpectedRefusalDetail {
                entry_mode,
                check_kind,
                operation,
                actual_refusal_detail,
                detail,
            } => write!(
                f,
                "unexpected refusal detail ({}, {}, {}, actual={:?}): {}",
                entry_mode.name(),
                check_kind.name(),
                operation.name(),
                actual_refusal_detail,
                detail
            ),
            Self::SingleUseTicketNotRecovered {
                entry_mode,
                check_kind,
                operation,
                expected_ticket_form,
                recovered_ticket_form,
            } => write!(
                f,
                "single-use stage ticket not recovered intact ({}, {}, {}, expected={}, actual={:?})",
                entry_mode.name(),
                check_kind.name(),
                operation.name(),
                expected_ticket_form,
                recovered_ticket_form
            ),
            Self::OutputConformanceMismatch {
                entry_mode,
                check_kind,
                operation,
                detail,
            } => write!(
                f,
                "output conformance mismatch ({}, {}, {}): {}",
                entry_mode.name(),
                check_kind.name(),
                operation.name(),
                detail
            ),
        }
    }
}

impl Error for SeedHostContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::Composition(inner) => Some(inner),
            Self::Boundary(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::EmptyEntryModes
            | Self::ZeroProptestCases
            | Self::HarnessSetup { .. }
            | Self::UnexpectedCallRefusal { .. }
            | Self::ExpectedValueRefusalMissing { .. }
            | Self::UnexpectedErrorDisposition { .. }
            | Self::UnexpectedRefusalDetail { .. }
            | Self::SingleUseTicketNotRecovered { .. }
            | Self::OutputConformanceMismatch { .. } => None,
        }
    }
}

impl Debug for SeedHostContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let declaration = self
            .harness
            .read_declaration(ReadHarnessDeclarationParams, ReadHarnessDeclarationPayload);
        f.debug_struct("SeedHostContractRunnerDeps")
            .field("member_id", &declaration.member_id().name())
            .finish()
    }
}
