//! Closed-set identifier projections, boundary admissions, disposition predicates, slot-boundary projections, and [`super::SeedHostBoundaryError`] conversions for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::MerkleCommitmentError;
use protocol_products::piece_geometry::PieceGeometryError;
use protocol_products::swarm_locators::SwarmLocatorsError;

use crate::declaration::{SeedHostDeclarationError, SeedHostInputSlot, SeedHostOutputSlot};

use super::interface::{
    SeedHostBoundaryError, SeedHostCustodyChallengeFailureKind,
    SeedHostCustodyChallengeFailureKindAdmissionReturn, SeedHostDisposition,
    SeedHostDispositionAdmissionReturn, SeedHostDispositionPhase, SeedHostErrorCauseKind,
    SeedHostErrorCauseKindAdmissionReturn, SeedHostErrorDomain, SeedHostErrorDomainAdmissionReturn,
    SeedHostHoldingConflictKind, SeedHostHoldingConflictKindAdmissionReturn,
    SeedHostPostOrInFlightDisposition, SeedHostPreEffectDisposition, SeedHostReplayDisposition,
    SeedHostReplayDispositionNarrowing, SeedHostSlotBoundary, SeedHostSlotDirection,
    SeedHostSlotDirectionAdmissionReturn, SeedHostValidationError,
};
use super::interface_identifiers::InternalIdentifierAdmissionReturn;

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: SeedHostErrorDomain,
    candidate: &str,
) -> InternalIdentifierAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(SeedHostValidationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: SeedHostErrorDomain,
    wire_code: u8,
) -> InternalIdentifierAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(SeedHostValidationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier_admissions_and_display {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant by total comparison across `Self::ALL`.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary `u8` wire code into its owning closed variant by total comparison across `Self::ALL`.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.name())
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = SeedHostValidationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = SeedHostValidationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl SeedHostErrorDomain {
    /// Complete ordered array of all six closed [`SeedHostErrorDomain`] variants (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::Disposition,
        Self::SlotDirection,
        Self::ChallengeFailureKind,
        Self::HoldingConflictKind,
        Self::CauseKind,
    ];

    /// Total canonical lowercase snake-case spelling for this error identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::SlotDirection => "slot_direction",
            Self::ChallengeFailureKind => "challenge_failure_kind",
            Self::HoldingConflictKind => "holding_conflict_kind",
            Self::CauseKind => "cause_kind",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`, with `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Disposition => 2_u8,
            Self::SlotDirection => 3_u8,
            Self::ChallengeFailureKind => 4_u8,
            Self::HoldingConflictKind => 5_u8,
            Self::CauseKind => 6_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostErrorDomain,
    SeedHostErrorDomainAdmissionReturn,
    SeedHostErrorDomain::Domain
);

impl SeedHostDisposition {
    /// Complete ordered array of all four closed [`SeedHostDisposition`] variants (`1_u8..=4_u8`).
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

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`, with `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Returns `true` on `ValueRefusal` and `PreEffectFailure` and `false` once an irreversible custody mutation settles or enters ambiguous in-flight lease custody (`SW-03`).
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Returns `true` solely on `AmbiguousInFlightFailure`, flagging unsettled in-flight lease custody requiring reconciliation (`SW-03`).
    #[must_use]
    pub const fn requires_reconciliation(self) -> bool {
        match self {
            Self::AmbiguousInFlightFailure => true,
            Self::ValueRefusal | Self::PreEffectFailure | Self::SettledPostEffectFailure => false,
        }
    }

    /// Partitions `self` into its pre-effect recoverable or post/in-flight non-recoverable subset (`SW-03`).
    #[must_use]
    pub const fn classify_phase(self) -> SeedHostDispositionPhase {
        match self {
            Self::ValueRefusal => {
                SeedHostDispositionPhase::PreEffect(SeedHostPreEffectDisposition::ValueRefusal)
            }
            Self::PreEffectFailure => {
                SeedHostDispositionPhase::PreEffect(SeedHostPreEffectDisposition::PreEffectFailure)
            }
            Self::SettledPostEffectFailure => SeedHostDispositionPhase::PostOrInFlight(
                SeedHostPostOrInFlightDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => SeedHostDispositionPhase::PostOrInFlight(
                SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
            ),
        }
    }

    /// Narrows `self` into [`SeedHostReplayDisposition`] when admitted for `ReplayedFailure`, or returns `Unchanged(self)`.
    #[must_use]
    pub const fn narrow_for_replay(self) -> SeedHostReplayDispositionNarrowing {
        match self {
            Self::ValueRefusal => SeedHostReplayDispositionNarrowing::Admitted(
                SeedHostReplayDisposition::ValueRefusal,
            ),
            Self::SettledPostEffectFailure => SeedHostReplayDispositionNarrowing::Admitted(
                SeedHostReplayDisposition::SettledPostEffect,
            ),
            Self::PreEffectFailure | Self::AmbiguousInFlightFailure => {
                SeedHostReplayDispositionNarrowing::Unchanged(self)
            }
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostDisposition,
    SeedHostDispositionAdmissionReturn,
    SeedHostErrorDomain::Disposition
);

impl SeedHostSlotDirection {
    /// Complete ordered array of all two closed [`SeedHostSlotDirection`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Input, Self::Output];

    /// Total canonical lowercase snake-case spelling for this slot direction.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Output => "output",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`, with `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Input => 1_u8,
            Self::Output => 2_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostSlotDirection,
    SeedHostSlotDirectionAdmissionReturn,
    SeedHostErrorDomain::SlotDirection
);

impl SeedHostCustodyChallengeFailureKind {
    /// Complete ordered array of all five closed [`SeedHostCustodyChallengeFailureKind`] variants (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::FalsePossessionMissingObject,
        Self::ExternalLocatorUnmapped,
        Self::ChallengeResponseRelationMismatch,
        Self::MerkleAuthenticationInvalid,
        Self::UnverifiedCustodyState,
    ];

    /// Total canonical lowercase snake-case spelling for this custody-challenge failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FalsePossessionMissingObject => "false_possession_missing_object",
            Self::ExternalLocatorUnmapped => "external_locator_unmapped",
            Self::ChallengeResponseRelationMismatch => "challenge_response_relation_mismatch",
            Self::MerkleAuthenticationInvalid => "merkle_authentication_invalid",
            Self::UnverifiedCustodyState => "unverified_custody_state",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`, with `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FalsePossessionMissingObject => 1_u8,
            Self::ExternalLocatorUnmapped => 2_u8,
            Self::ChallengeResponseRelationMismatch => 3_u8,
            Self::MerkleAuthenticationInvalid => 4_u8,
            Self::UnverifiedCustodyState => 5_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostCustodyChallengeFailureKind,
    SeedHostCustodyChallengeFailureKindAdmissionReturn,
    SeedHostErrorDomain::ChallengeFailureKind
);

impl SeedHostHoldingConflictKind {
    /// Complete ordered array of all five closed [`SeedHostHoldingConflictKind`] variants (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::HoldingNotFound,
        Self::ObligatedHoldingNonEvictable,
        Self::ObligatedHoldingDowngradeForbidden,
        Self::InvalidCustodyStateTransition,
        Self::ImmutableMetadataMismatch,
    ];

    /// Total canonical lowercase snake-case spelling for this holding-conflict kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HoldingNotFound => "holding_not_found",
            Self::ObligatedHoldingNonEvictable => "obligated_holding_non_evictable",
            Self::ObligatedHoldingDowngradeForbidden => "obligated_holding_downgrade_forbidden",
            Self::InvalidCustodyStateTransition => "invalid_custody_state_transition",
            Self::ImmutableMetadataMismatch => "immutable_metadata_mismatch",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`, with `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HoldingNotFound => 1_u8,
            Self::ObligatedHoldingNonEvictable => 2_u8,
            Self::ObligatedHoldingDowngradeForbidden => 3_u8,
            Self::InvalidCustodyStateTransition => 4_u8,
            Self::ImmutableMetadataMismatch => 5_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostHoldingConflictKind,
    SeedHostHoldingConflictKindAdmissionReturn,
    SeedHostErrorDomain::HoldingConflictKind
);

impl SeedHostErrorCauseKind {
    /// Complete ordered array of all two closed [`SeedHostErrorCauseKind`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Total canonical lowercase snake-case spelling for this error cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`, with `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MemberSource => 1_u8,
            Self::RefusalDetail => 2_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostErrorCauseKind,
    SeedHostErrorCauseKindAdmissionReturn,
    SeedHostErrorDomain::CauseKind
);

impl SeedHostSlotBoundary {
    /// Projects [`SeedHostSlotDirection::Input`] on `Input(_)` and [`SeedHostSlotDirection::Output`] on `Output(_)`.
    #[must_use]
    pub const fn direction(self) -> SeedHostSlotDirection {
        match self {
            Self::Input(_) => SeedHostSlotDirection::Input,
            Self::Output(_) => SeedHostSlotDirection::Output,
        }
    }

    /// Projects `Some(slot)` on `Input(slot)` and `None` on `Output(_)`.
    #[must_use]
    pub const fn input_slot(self) -> Option<SeedHostInputSlot> {
        match self {
            Self::Input(slot) => Some(slot),
            Self::Output(_) => None,
        }
    }

    /// Projects `Some(slot)` on `Output(slot)` and `None` on `Input(_)`.
    #[must_use]
    pub const fn output_slot(self) -> Option<SeedHostOutputSlot> {
        match self {
            Self::Input(_) => None,
            Self::Output(slot) => Some(slot),
        }
    }

    /// Projects the canonical slot spelling from the underlying [`SeedHostInputSlot`] or [`SeedHostOutputSlot`].
    #[must_use]
    pub const fn slot_name(self) -> &'static str {
        match self {
            Self::Input(slot) => slot.name(),
            Self::Output(slot) => slot.name(),
        }
    }
}

impl Display for SeedHostSlotBoundary {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.direction().name(), self.slot_name())
    }
}

impl From<SeedHostDeclarationError> for SeedHostBoundaryError {
    fn from(value: SeedHostDeclarationError) -> Self {
        Self::Declaration(value)
    }
}

impl From<SecretWrapperError> for SeedHostBoundaryError {
    fn from(value: SecretWrapperError) -> Self {
        Self::SecretWrapper(value)
    }
}

impl From<SingleUseWrapperError> for SeedHostBoundaryError {
    fn from(value: SingleUseWrapperError) -> Self {
        Self::SingleUseWrapper(value)
    }
}

impl From<IdempotencyPrimitiveError> for SeedHostBoundaryError {
    fn from(value: IdempotencyPrimitiveError) -> Self {
        Self::IdempotencyPrimitive(value)
    }
}

impl From<DeploymentIdentityError> for SeedHostBoundaryError {
    fn from(value: DeploymentIdentityError) -> Self {
        Self::DeploymentIdentity(value)
    }
}

impl From<PieceGeometryError> for SeedHostBoundaryError {
    fn from(value: PieceGeometryError) -> Self {
        Self::PieceGeometry(value)
    }
}

impl From<MerkleCommitmentError> for SeedHostBoundaryError {
    fn from(value: MerkleCommitmentError) -> Self {
        Self::MerkleCommitment(value)
    }
}

impl From<SwarmLocatorsError> for SeedHostBoundaryError {
    fn from(value: SwarmLocatorsError) -> Self {
        Self::SwarmLocators(value)
    }
}

impl Display for SeedHostBoundaryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(inner) => Display::fmt(inner, f),
            Self::SecretWrapper(inner) => Display::fmt(inner, f),
            Self::SingleUseWrapper(inner) => Display::fmt(inner, f),
            Self::IdempotencyPrimitive(inner) => Display::fmt(inner, f),
            Self::DeploymentIdentity(inner) => Display::fmt(inner, f),
            Self::PieceGeometry(inner) => Display::fmt(inner, f),
            Self::MerkleCommitment(inner) => Display::fmt(inner, f),
            Self::SwarmLocators(inner) => Display::fmt(inner, f),
        }
    }
}

impl Error for SeedHostBoundaryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::PieceGeometry(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::SwarmLocators(inner) => Some(inner),
        }
    }
}
