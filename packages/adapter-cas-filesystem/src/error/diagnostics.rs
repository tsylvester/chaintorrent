//! Secret-free `Debug` and `Display` implementations, `std::error::Error::source`, and outer `PartialEq`/`Eq` for [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::FILESYSTEM_CAS_IDENTIFIER;

use super::interface::{
    FilesystemCasError, FilesystemCasErrorCause, FilesystemCasErrorConstructorError,
    FilesystemCasErrorConstructorParams, FilesystemCasErrorInvariantViolation,
    FilesystemCasErrorRecoverySplit, FilesystemCasPostCustodyErrorParams,
    FilesystemCasPreEffectErrorParams,
};

#[cfg(any(test, feature = "test-support"))]
fn tickets_equal(lhs: Option<&SingleUseWrapper>, rhs: Option<&SingleUseWrapper>) -> bool {
    lhs == rhs
}

#[cfg(not(any(test, feature = "test-support")))]
fn tickets_equal(lhs: Option<&SingleUseWrapper>, rhs: Option<&SingleUseWrapper>) -> bool {
    lhs.map(SingleUseWrapper::form_descriptor) == rhs.map(SingleUseWrapper::form_descriptor)
}

impl Debug for FilesystemCasPreEffectErrorParams {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FilesystemCasPreEffectErrorParams")
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.name())
            .field("cause", &self.cause)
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

impl Debug for FilesystemCasPostCustodyErrorParams {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FilesystemCasPostCustodyErrorParams")
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.into_operation_kind().name())
            .field("cause", &self.cause)
            .finish()
    }
}

impl Debug for FilesystemCasErrorConstructorParams {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FilesystemCasErrorConstructorParams")
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.name())
            .field("cause", &self.cause)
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

impl Display for FilesystemCasErrorInvariantViolation {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PostCustodyOnReadOnlyOperation {
                disposition,
                operation,
            } => write!(
                formatter,
                "post-custody disposition {} is forbidden on read-only CAS operation {}",
                disposition.name(),
                operation.name()
            ),
            Self::SingleUseTicketOnPostCustody { disposition } => write!(
                formatter,
                "post-custody disposition {} must not carry an unconsumed single-use ticket",
                disposition.name()
            ),
        }
    }
}

impl std::error::Error for FilesystemCasErrorInvariantViolation {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

impl Debug for FilesystemCasErrorConstructorError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FilesystemCasErrorConstructorError")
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

impl Display for FilesystemCasErrorConstructorError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.unconsumed_single_use_ticket {
            Some(ticket) => write!(
                formatter,
                "cas member {} error construction rejected (preserved_ticket={}): {}",
                FILESYSTEM_CAS_IDENTIFIER.name(),
                ticket.form_descriptor(),
                self.reason
            ),
            None => write!(
                formatter,
                "cas member {} error construction rejected: {}",
                FILESYSTEM_CAS_IDENTIFIER.name(),
                self.reason
            ),
        }
    }
}

impl std::error::Error for FilesystemCasErrorConstructorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemCasErrorConstructorError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.unconsumed_single_use_ticket == other.unconsumed_single_use_ticket
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemCasErrorConstructorError {}

impl Debug for FilesystemCasError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FilesystemCasError")
            .field("member", &FILESYSTEM_CAS_IDENTIFIER.name())
            .field("operation", &self.operation().name())
            .field("disposition", &self.disposition().name())
            .field("cause_kind", &self.cause_kind().name())
            .field("cause", &self.cause)
            .field(
                "unconsumed_single_use_ticket_form",
                &self.unconsumed_single_use_ticket_form(),
            )
            .field("recovery_action", &self.recovery_action().name())
            .finish()
    }
}

impl Display for FilesystemCasError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "cas member {} operation {} failed (disposition={}",
            FILESYSTEM_CAS_IDENTIFIER.name(),
            self.operation().name(),
            self.disposition().name()
        )?;
        if let Some(ticket_form) = self.unconsumed_single_use_ticket_form() {
            write!(formatter, ", unconsumed_ticket={ticket_form}")?;
        }
        write!(
            formatter,
            "): {} [recovery={}]",
            self.cause,
            self.recovery_action().name()
        )
    }
}

impl std::error::Error for FilesystemCasError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            FilesystemCasErrorCause::Filesystem(err) => Some(err.as_ref()),
            FilesystemCasErrorCause::IdempotencyStore(err) => Some(err.as_ref()),
            FilesystemCasErrorCause::Hashing(err) => Some(err.as_ref()),
            FilesystemCasErrorCause::Storage(err) => Some(err.as_ref()),
            FilesystemCasErrorCause::PortValidation(err) => Some(err.as_ref()),
            FilesystemCasErrorCause::SecretMaterialForbidden { .. }
            | FilesystemCasErrorCause::BoundaryFailure { .. } => None,
        }
    }
}

impl PartialEq for FilesystemCasError {
    fn eq(&self, other: &Self) -> bool {
        self.operation() == other.operation()
            && self.disposition() == other.disposition()
            && self.cause == other.cause
            && tickets_equal(
                self.unconsumed_single_use_ticket(),
                other.unconsumed_single_use_ticket(),
            )
    }
}

impl Eq for FilesystemCasError {}

impl Debug for FilesystemCasErrorRecoverySplit {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FilesystemCasErrorRecoverySplit")
            .field("error", &self.error)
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

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemCasErrorRecoverySplit {
    fn eq(&self, other: &Self) -> bool {
        self.error == other.error
            && self.unconsumed_single_use_ticket == other.unconsumed_single_use_ticket
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemCasErrorRecoverySplit {}
