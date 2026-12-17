//! [`super::SeedHostValidationError`], [`super::SeedHostErrorConstructionError`], and [`super::SeedHostErrorConstructionErrorParts`] implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{SeedHostHoldingKind, SeedHostSingleUseTicket};

use super::interface::{
    SeedHostErrorConstructionError, SeedHostErrorConstructionErrorParts, SeedHostValidationError,
};

impl Display for SeedHostValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier spelling '{}' in seed-host error domain {}",
                unrecognized_name,
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} in seed-host error domain {}",
                domain.name()
            ),
            Self::ChallengeDetailSchemeMismatch {
                root_scheme_id,
                challenge_form_scheme_id,
            } => write!(
                f,
                "custody-challenge detail root scheme {} disagrees with challenge form scheme {}",
                root_scheme_id.name(),
                challenge_form_scheme_id.name()
            ),
            Self::UnverifiedChallengeCarriesVerifiedCustodyState { custody_state } => write!(
                f,
                "unverified_custody_state challenge failure cannot carry archive-visible custody state {}",
                custody_state.name()
            ),
            Self::AbsentHoldingCarriesCurrentState => f.write_str(
                "holding_not_found conflict detail cannot carry current holding or custody state",
            ),
            Self::ObligatedConflictRequiresObligatedHoldingKind {
                actual_holding_kind,
            } => write!(
                f,
                "obligated holding conflict requires current_holding_kind=obligated, observed {}",
                actual_holding_kind.map_or("none", SeedHostHoldingKind::name)
            ),
            Self::ConflictMetadataIncompatibleWithObjectRole { object_role } => write!(
                f,
                "holding conflict metadata is incompatible with object role {}",
                object_role.name()
            ),
            Self::ConflictLocatorSchemeMismatch {
                root_scheme_id,
                locator_scheme_id,
            } => write!(
                f,
                "holding conflict root scheme {} disagrees with expected locator scheme {}",
                root_scheme_id.name(),
                locator_scheme_id.name()
            ),
            Self::SingleUseRecoveryForbiddenForDisposition { disposition } => write!(
                f,
                "single-use ticket recovery is forbidden on seed-host disposition {}",
                disposition.name()
            ),
            Self::ReplayedFailureCarriesSingleUseTicket => {
                f.write_str("replayed settled failure cannot carry an unconsumed single-use ticket")
            }
            Self::AlreadyClaimedOutputCarriesSingleUseTicket => f.write_str(
                "already-claimed single-use output refusal cannot carry an unconsumed single-use ticket",
            ),
            Self::MissingMemberIdForMemberSource => {
                f.write_str("opaque member-source error cause requires explicit member_id attribution")
            }
            Self::ContradictoryUnselectedMemberId {
                attributed_member_id,
                unselected_identifier,
            } => write!(
                f,
                "attributed member_id {} contradicts unselected identifier {}",
                attributed_member_id.name(),
                unselected_identifier.name()
            ),
            Self::DispositionIncompatibleWithRefusalDetail { disposition } => write!(
                f,
                "seed-host disposition {} is incompatible with refusal detail",
                disposition.name()
            ),
        }
    }
}

impl Error for SeedHostValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl SeedHostErrorConstructionError {
    /// Borrows the typed [`SeedHostValidationError`] explaining why [`super::SeedHostError::try_new`] refused construction.
    #[must_use]
    pub fn reason(&self) -> &SeedHostValidationError {
        &self.inner.reason
    }

    /// Projects the [`SingleUseFormDescriptor`] of any preserved single-use ticket without reading payload bytes.
    #[must_use]
    pub fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor> {
        self.inner
            .unconsumed_single_use_ticket
            .as_ref()
            .map(SeedHostSingleUseTicket::single_use_form_descriptor)
    }

    /// Consumes `self` and recovers any preserved [`SeedHostSingleUseTicket`] by value.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SeedHostSingleUseTicket> {
        let inner = *self.inner;
        inner.unconsumed_single_use_ticket
    }

    /// Consumes `self` and decomposes it into owned [`SeedHostErrorConstructionErrorParts`].
    #[must_use]
    pub fn into_parts(self) -> SeedHostErrorConstructionErrorParts {
        let inner = *self.inner;
        SeedHostErrorConstructionErrorParts {
            reason: inner.reason,
            unconsumed_single_use_ticket: inner.unconsumed_single_use_ticket,
        }
    }
}

impl Debug for SeedHostErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedHostErrorConstructionError")
            .field("reason", &self.inner.reason)
            .field(
                "unconsumed_single_use_ticket_form",
                &self.unconsumed_single_use_ticket_form(),
            )
            .finish()
    }
}

impl Display for SeedHostErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.unconsumed_single_use_ticket_form() {
            Some(form) => write!(
                f,
                "seed-host error construction refused (unconsumed_ticket={form}): {}",
                self.inner.reason
            ),
            None => write!(
                f,
                "seed-host error construction refused: {}",
                self.inner.reason
            ),
        }
    }
}

impl Error for SeedHostErrorConstructionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.inner.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SeedHostErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.reason == other.inner.reason
            && self.inner.unconsumed_single_use_ticket == other.inner.unconsumed_single_use_ticket
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SeedHostErrorConstructionError {}

impl Debug for SeedHostErrorConstructionErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let ticket_form = self
            .unconsumed_single_use_ticket
            .as_ref()
            .map(SeedHostSingleUseTicket::single_use_form_descriptor);
        f.debug_struct("SeedHostErrorConstructionErrorParts")
            .field("reason", &self.reason)
            .field("unconsumed_single_use_ticket_form", &ticket_form)
            .finish()
    }
}

impl Display for SeedHostErrorConstructionErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let ticket_form = self
            .unconsumed_single_use_ticket
            .as_ref()
            .map(SeedHostSingleUseTicket::single_use_form_descriptor);
        match ticket_form {
            Some(form) => write!(
                f,
                "seed-host error construction refused (unconsumed_ticket={form}): {}",
                self.reason
            ),
            None => write!(f, "seed-host error construction refused: {}", self.reason),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SeedHostErrorConstructionErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.unconsumed_single_use_ticket == other.unconsumed_single_use_ticket
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SeedHostErrorConstructionErrorParts {}
