//! Outer equality, form-descriptor-only `Debug` and `Display`, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use seed_host_port::declaration::SeedHostSingleUseTicket;

use super::interface::{
    OwnedDeadlinePhaseKind, OwnedSeedHostError, OwnedSeedHostErrorDetail, OwnedSeedHostErrorSplit,
    OwnedSeedHostTicketAttachError, OwnedSeedHostTicketAttachErrorParts,
    OwnedSeedHostTicketAttachReason,
};

#[cfg(any(test, feature = "test-support"))]
fn tickets_eq(left: &SeedHostSingleUseTicket, right: &SeedHostSingleUseTicket) -> bool {
    left == right
}

#[cfg(not(any(test, feature = "test-support")))]
fn tickets_eq(left: &SeedHostSingleUseTicket, right: &SeedHostSingleUseTicket) -> bool {
    left.single_use_form_descriptor() == right.single_use_form_descriptor()
}

fn optional_tickets_eq(
    left: Option<&SeedHostSingleUseTicket>,
    right: Option<&SeedHostSingleUseTicket>,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left_ticket), Some(right_ticket)) => tickets_eq(left_ticket, right_ticket),
        (None, Some(_)) | (Some(_), None) => false,
    }
}

impl Display for OwnedSeedHostTicketAttachReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::DispositionForbidsSingleUseRecovery { disposition } => write!(
                f,
                "single-use ticket recovery is forbidden for disposition {}",
                disposition.name()
            ),
            Self::TicketAlreadyAttached => {
                f.write_str("an unconsumed single-use ticket is already attached")
            }
        }
    }
}

impl Error for OwnedSeedHostTicketAttachReason {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl OwnedSeedHostTicketAttachError {
    /// Returns the typed refusal reason explaining why ticket attachment failed.
    #[must_use]
    pub const fn reason(&self) -> OwnedSeedHostTicketAttachReason {
        self.repr.reason
    }

    /// Borrows the original [`OwnedSeedHostError`] preserved intact by move.
    #[must_use]
    pub const fn error(&self) -> &OwnedSeedHostError {
        &self.repr.error
    }

    /// Consumes this refusal and returns `(reason, error, unconsumed_ticket)` by move without dropping the ticket.
    #[must_use]
    pub fn into_parts(self) -> OwnedSeedHostTicketAttachErrorParts {
        let repr = *self.repr;
        OwnedSeedHostTicketAttachErrorParts {
            reason: repr.reason,
            error: repr.error,
            unconsumed_ticket: repr.unconsumed_ticket,
        }
    }
}

impl Debug for OwnedSeedHostTicketAttachErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedSeedHostTicketAttachErrorParts")
            .field("reason", &self.reason)
            .field("error", &self.error)
            .field(
                "unconsumed_ticket_form",
                &self.unconsumed_ticket.single_use_form_descriptor(),
            )
            .finish()
    }
}

impl PartialEq for OwnedSeedHostTicketAttachErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.error == other.error
            && tickets_eq(&self.unconsumed_ticket, &other.unconsumed_ticket)
    }
}

impl Eq for OwnedSeedHostTicketAttachErrorParts {}

impl Debug for OwnedSeedHostTicketAttachError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedSeedHostTicketAttachError")
            .field("reason", &self.repr.reason)
            .field("error", &self.repr.error)
            .field(
                "unconsumed_ticket_form",
                &self.repr.unconsumed_ticket.single_use_form_descriptor(),
            )
            .finish()
    }
}

impl Display for OwnedSeedHostTicketAttachError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "failed to attach single-use ticket (form={}): {} (error: {})",
            self.repr.unconsumed_ticket.single_use_form_descriptor(),
            self.repr.reason,
            self.repr.error
        )
    }
}

impl Error for OwnedSeedHostTicketAttachError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.repr.reason)
    }
}

impl PartialEq for OwnedSeedHostTicketAttachError {
    fn eq(&self, other: &Self) -> bool {
        self.repr.reason == other.repr.reason
            && self.repr.error == other.repr.error
            && tickets_eq(&self.repr.unconsumed_ticket, &other.repr.unconsumed_ticket)
    }
}

impl Eq for OwnedSeedHostTicketAttachError {}

impl Debug for OwnedSeedHostErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let ticket_form = self
            .unconsumed_single_use_ticket
            .as_ref()
            .map(SeedHostSingleUseTicket::single_use_form_descriptor);
        f.debug_struct("OwnedSeedHostErrorSplit")
            .field("error_without_ticket", &self.error_without_ticket)
            .field("unconsumed_single_use_ticket_form", &ticket_form)
            .finish()
    }
}

impl PartialEq for OwnedSeedHostErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_ticket == other.error_without_ticket
            && optional_tickets_eq(
                self.unconsumed_single_use_ticket.as_ref(),
                other.unconsumed_single_use_ticket.as_ref(),
            )
    }
}

impl Eq for OwnedSeedHostErrorSplit {}

impl Debug for OwnedSeedHostError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedSeedHostError")
            .field("member", &self.member())
            .field("operation", &self.repr.operation)
            .field("kind", &self.kind())
            .field("disposition", &self.disposition())
            .field("recovery_action", &self.recovery_action())
            .field("detail", &self.repr.detail)
            .field(
                "unconsumed_single_use_ticket_form",
                &self.unconsumed_single_use_ticket_form(),
            )
            .finish()
    }
}

impl PartialEq for OwnedSeedHostError {
    fn eq(&self, other: &Self) -> bool {
        self.repr.operation == other.repr.operation
            && self.repr.detail == other.repr.detail
            && optional_tickets_eq(
                self.repr.unconsumed_single_use_ticket.as_ref(),
                other.repr.unconsumed_single_use_ticket.as_ref(),
            )
    }
}

impl Eq for OwnedSeedHostError {}

impl Display for OwnedSeedHostError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "seed_host_member={} kind={} disposition={} recovery_action={}",
            self.member().name(),
            self.kind().name(),
            self.disposition().name(),
            self.recovery_action().name(),
        )?;
        if let Some(operation) = self.repr.operation {
            write!(f, " operation={}", operation.name())?;
        }
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::DeclarationInvariant { source } => {
                write!(f, " cause={source}")?;
            }
            OwnedSeedHostErrorDetail::ClockDependency {
                clock_operation,
                source,
            } => {
                write!(
                    f,
                    " clock_operation={} cause={source}",
                    clock_operation.name()
                )?;
            }
            OwnedSeedHostErrorDetail::FilesystemDependency {
                filesystem_operation,
                source,
            } => {
                write!(
                    f,
                    " filesystem_operation={} cause={source}",
                    filesystem_operation.name()
                )?;
            }
            OwnedSeedHostErrorDetail::IdempotencyStoreDependency {
                store_operation,
                source,
            } => {
                write!(
                    f,
                    " store_operation={} cause={source}",
                    store_operation.name()
                )?;
            }
            OwnedSeedHostErrorDetail::StorageDependency {
                storage_table,
                source,
            } => {
                write!(f, " storage_table={} cause={source}", storage_table.name())?;
            }
            OwnedSeedHostErrorDetail::TransportDependency {
                transport_operation,
                source,
            } => {
                write!(
                    f,
                    " transport_operation={} cause={source}",
                    transport_operation.name()
                )?;
            }
            OwnedSeedHostErrorDetail::HashingDependency {
                hashing_operation,
                source,
            } => {
                write!(
                    f,
                    " hashing_operation={} cause={source}",
                    hashing_operation.name()
                )?;
            }
            OwnedSeedHostErrorDetail::LocalOutboardIntegrity { reason } => {
                write!(f, " outboard_reason={}", reason.name())?;
            }
            OwnedSeedHostErrorDetail::HoldingPolicyConflict { reason } => {
                write!(f, " holding_policy_reason={}", reason.name())?;
            }
            OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { reason } => {
                write!(f, " pause_reason={}", reason.name())?;
            }
            OwnedSeedHostErrorDetail::CallDeadlineExpired {
                deadline_millis,
                phase_kind,
            } => {
                let phase_name = match phase_kind {
                    OwnedDeadlinePhaseKind::PreEffect => "pre_effect",
                    OwnedDeadlinePhaseKind::AmbiguousInFlight => "ambiguous_in_flight",
                };
                write!(
                    f,
                    " deadline_millis={deadline_millis} deadline_phase={phase_name}"
                )?;
            }
        }
        if let Some(ticket_form) = self.unconsumed_single_use_ticket_form() {
            write!(f, " unconsumed_single_use_ticket_form={ticket_form}")?;
        }
        Ok(())
    }
}

impl Error for OwnedSeedHostError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::DeclarationInvariant { source } => Some(source),
            OwnedSeedHostErrorDetail::ClockDependency { source, .. } => Some(source),
            OwnedSeedHostErrorDetail::FilesystemDependency { source, .. } => Some(source),
            OwnedSeedHostErrorDetail::IdempotencyStoreDependency { source, .. } => Some(source),
            OwnedSeedHostErrorDetail::StorageDependency { source, .. } => Some(source),
            OwnedSeedHostErrorDetail::TransportDependency { source, .. } => Some(source),
            OwnedSeedHostErrorDetail::HashingDependency { source, .. } => Some(source),
            OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }
}
