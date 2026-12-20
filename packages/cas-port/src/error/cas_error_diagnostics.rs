//! `CasError` inspection, opaque member-source downcasting, single-use recovery extractors, `CasErrorConstructorError`, secret-free `Debug`/`Display`, `Error::source`, and `test-support` outer equality for [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::{CasIdentifier, CasOperationKind};

use super::interface::{CasDisposition, CasRecoveryAction};
use super::interface_error::{
    CasError, CasErrorCause, CasErrorCauseRef, CasErrorConstructorError,
    CasErrorInvariantViolation, CasErrorRecoverySplit,
};
use super::interface_refusal::CasRefusalDetail;

impl CasError {
    /// Returns the concrete-independent [`CasDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> CasDisposition {
        self.disposition
    }

    /// Returns the failed [`CasOperationKind`].
    #[must_use]
    pub const fn operation(&self) -> CasOperationKind {
        self.operation
    }

    /// Returns the selected [`CasIdentifier`] when attributed to a member, or `None`.
    #[must_use]
    pub const fn member_identifier(&self) -> Option<CasIdentifier> {
        match &self.cause {
            CasErrorCause::Member { identifier, .. } => Some(*identifier),
            CasErrorCause::Refusal { member, .. } => *member,
        }
    }

    /// Borrows a read-only view of this error's cause without consuming `self`.
    #[must_use]
    pub fn cause(&self) -> CasErrorCauseRef<'_> {
        match &self.cause {
            CasErrorCause::Member { identifier, source } => CasErrorCauseRef::Member {
                identifier: *identifier,
                source: source.as_ref(),
            },
            CasErrorCause::Refusal { member, detail } => CasErrorCauseRef::Refusal {
                member: *member,
                detail,
            },
        }
    }

    /// Borrows the family-level [`CasRefusalDetail`] when this error carries a refusal cause, or `None` on an opaque member error.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&CasRefusalDetail> {
        match &self.cause {
            CasErrorCause::Member { .. } => None,
            CasErrorCause::Refusal { detail, .. } => Some(detail),
        }
    }

    /// Borrows the opaque member error source when this error carries a `Member` cause, or `None` on a `Refusal` cause.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        match &self.cause {
            CasErrorCause::Member { source, .. } => Some(source.as_ref()),
            CasErrorCause::Refusal { .. } => None,
        }
    }

    /// Recovers a typed shared reference `&E` to the opaque member error exclusively when `E` matches the concrete member error type.
    #[must_use]
    pub fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            CasErrorCause::Member { source, .. } => source.downcast_ref::<E>(),
            CasErrorCause::Refusal { .. } => None,
        }
    }

    /// Projects the deterministic safe [`CasRecoveryAction`] for this error (`XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> CasRecoveryAction {
        match &self.cause {
            CasErrorCause::Member { .. } => match self.disposition {
                CasDisposition::ValueRefusal | CasDisposition::PreEffectFailure => {
                    CasRecoveryAction::InspectMemberAdapterDiagnosticsAndRetryPreEffect
                }
                CasDisposition::SettledPostEffectFailure => {
                    CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate
                }
                CasDisposition::AmbiguousInFlightFailure => {
                    CasRecoveryAction::AwaitActiveLeaseOrReconcileLapsedKey
                }
            },
            CasErrorCause::Refusal { detail, .. } => detail.recovery_action(),
        }
    }

    /// Borrows the unconsumed [`SingleUseWrapper`] when present without consuming `self`.
    #[must_use]
    pub const fn unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper> {
        self.unconsumed_single_use_ticket.as_ref()
    }

    /// Projects the secret-free [`SingleUseFormDescriptor`] of any carried unconsumed ticket without exposing payload bytes.
    #[must_use]
    pub const fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor> {
        match &self.unconsumed_single_use_ticket {
            Some(ticket) => Some(ticket.form_descriptor()),
            None => None,
        }
    }

    /// Consumes this error and returns any carried unconsumed [`SingleUseWrapper`] by move.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper> {
        self.unconsumed_single_use_ticket
    }

    /// Consumes this error and moves any unconsumed [`SingleUseWrapper`] into [`CasErrorRecoverySplit`] while preserving `disposition`, `operation`, and any opaque member error intact inside `split.error`.
    #[must_use]
    pub fn into_recovery_split(self) -> CasErrorRecoverySplit {
        let Self {
            disposition,
            operation,
            cause,
            unconsumed_single_use_ticket,
        } = self;
        CasErrorRecoverySplit {
            error: Self {
                disposition,
                operation,
                cause,
                unconsumed_single_use_ticket: None,
            },
            unconsumed_single_use_ticket,
        }
    }
}

impl Debug for CasError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("CasError");
        debug
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.name())
            .field("member", &self.member_identifier().map(CasIdentifier::name));
        match &self.cause {
            CasErrorCause::Member { source, .. } => {
                debug.field("member_source", &source);
            }
            CasErrorCause::Refusal { detail, .. } => {
                debug.field("refusal_detail", detail);
            }
        }
        debug
            .field(
                "unconsumed_single_use_ticket_form",
                &self.unconsumed_single_use_ticket_form(),
            )
            .field("recovery_action", &self.recovery_action().name())
            .finish()
    }
}

impl Display for CasError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "cas operation {} failed (disposition={}",
            self.operation.name(),
            self.disposition.name()
        )?;
        if let Some(member) = self.member_identifier() {
            write!(formatter, ", member={}", member.name())?;
        }
        if let Some(ticket_form) = self.unconsumed_single_use_ticket_form() {
            write!(formatter, ", unconsumed_ticket={ticket_form}")?;
        }
        match &self.cause {
            CasErrorCause::Member { source, .. } => {
                write!(
                    formatter,
                    "): {source} [recovery={}]",
                    self.recovery_action().name()
                )
            }
            CasErrorCause::Refusal { detail, .. } => {
                write!(
                    formatter,
                    "): {detail} [recovery={}]",
                    self.recovery_action().name()
                )
            }
        }
    }
}

impl std::error::Error for CasError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            CasErrorCause::Member { source, .. } => Some(source.as_ref()),
            CasErrorCause::Refusal { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CasError {
    fn eq(&self, other: &Self) -> bool {
        if self.disposition != other.disposition || self.operation != other.operation {
            return false;
        }
        let causes_equal = match (&self.cause, &other.cause) {
            (
                CasErrorCause::Member {
                    identifier: lhs_id, ..
                },
                CasErrorCause::Member {
                    identifier: rhs_id, ..
                },
            ) => lhs_id == rhs_id,
            (
                CasErrorCause::Refusal {
                    member: lhs_member,
                    detail: lhs_detail,
                },
                CasErrorCause::Refusal {
                    member: rhs_member,
                    detail: rhs_detail,
                },
            ) => lhs_member == rhs_member && lhs_detail == rhs_detail,
            (CasErrorCause::Member { .. }, CasErrorCause::Refusal { .. })
            | (CasErrorCause::Refusal { .. }, CasErrorCause::Member { .. }) => false,
        };
        causes_equal && self.unconsumed_single_use_ticket == other.unconsumed_single_use_ticket
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CasError {}

impl Display for CasErrorInvariantViolation {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PostCustodyDispositionOnReadOnlyOperation {
                disposition,
                operation,
            } => write!(
                formatter,
                "post-custody disposition {} is forbidden on read-only CAS operation {}",
                disposition.name(),
                operation.name()
            ),
            Self::PostCustodyDispositionCarriesSingleUseTicket { disposition } => write!(
                formatter,
                "post-custody disposition {} must not carry an unconsumed single-use ticket",
                disposition.name()
            ),
            Self::UnselectedIdentifierInvalidContext => write!(
                formatter,
                "unselected CAS member identifier requires member=None and a pre-effect disposition"
            ),
            Self::IrreversibleRefusalOnReadOnlyOperation { operation } => write!(
                formatter,
                "irreversible saga-custody refusal is forbidden on read-only CAS operation {}",
                operation.name()
            ),
            Self::ReadOnlyResumeRefusalOnIrreversibleOperation { operation } => write!(
                formatter,
                "read-only resume_by_key refusal is forbidden on mutating CAS operation {}",
                operation.into_operation_kind().name()
            ),
            Self::TicketlessRefusalCarriesSingleUseTicket => write!(
                formatter,
                "settled replay, duplicate single-use claim, and resume_by_key refusals must not carry an unconsumed single-use ticket"
            ),
        }
    }
}

impl std::error::Error for CasErrorInvariantViolation {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

impl CasErrorConstructorError {
    /// Returns the closed [`CasErrorInvariantViolation`] explaining why [`CasError::try_new`] refused construction.
    #[must_use]
    pub const fn reason(&self) -> CasErrorInvariantViolation {
        self.reason
    }

    /// Borrows any preserved unconsumed [`SingleUseWrapper`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper> {
        self.unconsumed_single_use_ticket.as_ref()
    }

    /// Consumes this boundary-refusal error and returns any preserved [`SingleUseWrapper`] by move.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper> {
        self.unconsumed_single_use_ticket
    }
}

impl Debug for CasErrorConstructorError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CasErrorConstructorError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_single_use_ticket_form",
                &self
                    .unconsumed_single_use_ticket
                    .as_ref()
                    .map(SingleUseWrapper::form_descriptor),
            )
            .finish()
    }
}

impl Display for CasErrorConstructorError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.unconsumed_single_use_ticket {
            Some(ticket) => write!(
                formatter,
                "invalid CasError construction (preserved_ticket={}): {}",
                ticket.form_descriptor(),
                self.reason
            ),
            None => write!(formatter, "invalid CasError construction: {}", self.reason),
        }
    }
}

impl std::error::Error for CasErrorConstructorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CasErrorConstructorError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.unconsumed_single_use_ticket == other.unconsumed_single_use_ticket
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CasErrorConstructorError {}
