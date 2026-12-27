//! Cause projections, companion struct diagnostics/equality, and [`ScheduledTaskErrorConstructionError`] implementations for [`super`].

use std::fmt::{Debug, Display, Formatter};

use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleOperationKind,
    SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::LifecyclePostCustodyDisposition;

use super::interface::{
    ScheduledTaskErrorCause, ScheduledTaskErrorConstructionError,
    ScheduledTaskErrorConstructionErrorParts, ScheduledTaskErrorConstructorParams,
    ScheduledTaskErrorSpec, ScheduledTaskErrorVerifiedParams, ScheduledTaskFailureSourceKind,
    ScheduledTaskLifecycleErrorParts, ScheduledTaskLifecycleErrorSplit,
    ScheduledTaskSupervisorFailureKind,
};

pub(super) fn write_authorization_form(
    f: &mut Formatter<'_>,
    form: LifecycleAuthorizationFormDescriptor,
) -> std::fmt::Result {
    write!(
        f,
        "{}:{}:{}:{}",
        form.authorization_kind.name(),
        form.privilege_scope.name(),
        form.lock_scope.name(),
        form.principal_id_form.name()
    )
}

pub(super) fn cause_std_error_source(
    cause: &ScheduledTaskErrorCause,
) -> Option<&(dyn std::error::Error + 'static)> {
    match cause {
        ScheduledTaskErrorCause::Supervisor { .. } => None,
        ScheduledTaskErrorCause::Filesystem(err) => Some(err.as_ref()),
        ScheduledTaskErrorCause::IdempotencyStore(err) => Some(err.as_ref()),
    }
}

impl ScheduledTaskErrorCause {
    /// Classifies whether this failure originated in the local Windows Task Scheduler supervisor, inner `filesystem-port`, or inner `idempotency-store-port`.
    #[must_use]
    pub const fn source_kind(&self) -> ScheduledTaskFailureSourceKind {
        match self {
            Self::Supervisor { .. } => ScheduledTaskFailureSourceKind::Supervisor,
            Self::Filesystem(_) => ScheduledTaskFailureSourceKind::Filesystem,
            Self::IdempotencyStore(_) => ScheduledTaskFailureSourceKind::IdempotencyStore,
        }
    }

    /// Returns the local Windows Task Scheduler supervisor failure kind when this cause is [`Self::Supervisor`].
    #[must_use]
    pub const fn supervisor_failure_kind(&self) -> Option<ScheduledTaskSupervisorFailureKind> {
        match self {
            Self::Supervisor { failure_kind } => Some(*failure_kind),
            Self::Filesystem(_) | Self::IdempotencyStore(_) => None,
        }
    }

    /// Borrows the preserved inner [`FilesystemError`] unchanged when this cause is [`Self::Filesystem`].
    #[must_use]
    pub fn filesystem_error(&self) -> Option<&FilesystemError> {
        match self {
            Self::Filesystem(err) => Some(err.as_ref()),
            Self::Supervisor { .. } | Self::IdempotencyStore(_) => None,
        }
    }

    /// Borrows the preserved inner [`IdempotencyStoreError`] unchanged when this cause is [`Self::IdempotencyStore`].
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::Supervisor { .. } | Self::Filesystem(_) => None,
        }
    }
}

impl PartialEq for ScheduledTaskErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Supervisor { failure_kind: lhs }, Self::Supervisor { failure_kind: rhs }) => {
                lhs == rhs
            }
            (Self::Filesystem(lhs), Self::Filesystem(rhs)) => lhs == rhs,
            (Self::IdempotencyStore(lhs), Self::IdempotencyStore(rhs)) => lhs == rhs,
            (Self::Supervisor { .. }, Self::Filesystem(_) | Self::IdempotencyStore(_))
            | (Self::Filesystem(_), Self::Supervisor { .. } | Self::IdempotencyStore(_))
            | (Self::IdempotencyStore(_), Self::Supervisor { .. } | Self::Filesystem(_)) => false,
        }
    }
}

impl Eq for ScheduledTaskErrorCause {}

impl Debug for ScheduledTaskErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Supervisor { failure_kind } => f
                .debug_struct("Supervisor")
                .field("failure_kind", failure_kind)
                .finish(),
            Self::Filesystem(err) => f.debug_tuple("Filesystem").field(err).finish(),
            Self::IdempotencyStore(err) => f.debug_tuple("IdempotencyStore").field(err).finish(),
        }
    }
}

impl Display for ScheduledTaskErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Supervisor { failure_kind } => f.write_str(failure_kind.name()),
            Self::Filesystem(err) => Display::fmt(err, f),
            Self::IdempotencyStore(err) => Display::fmt(err, f),
        }
    }
}

impl Debug for ScheduledTaskErrorSpec {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreCustodySupervisor {
                disposition,
                failure_kind,
                unconsumed_authorization,
            } => f
                .debug_struct("PreCustodySupervisor")
                .field("disposition", disposition)
                .field("failure_kind", failure_kind)
                .field(
                    "unconsumed_authorization_form",
                    &unconsumed_authorization
                        .as_ref()
                        .map(SingleUseLifecycleAuthorizationProduct::form_descriptor),
                )
                .finish(),
            Self::PostCustodySupervisor {
                disposition,
                failure_kind,
            } => f
                .debug_struct("PostCustodySupervisor")
                .field("disposition", disposition)
                .field("failure_kind", failure_kind)
                .finish(),
            Self::PreCustodyFilesystem {
                disposition,
                error,
                unconsumed_authorization,
            } => f
                .debug_struct("PreCustodyFilesystem")
                .field("disposition", disposition)
                .field("error", error)
                .field(
                    "unconsumed_authorization_form",
                    &unconsumed_authorization
                        .as_ref()
                        .map(SingleUseLifecycleAuthorizationProduct::form_descriptor),
                )
                .finish(),
            Self::PostCustodyFilesystem { disposition, error } => f
                .debug_struct("PostCustodyFilesystem")
                .field("disposition", disposition)
                .field("error", error)
                .finish(),
            Self::PreCustodyIdempotencyStore {
                disposition,
                error,
                unconsumed_authorization,
            } => f
                .debug_struct("PreCustodyIdempotencyStore")
                .field("disposition", disposition)
                .field("error", error)
                .field(
                    "unconsumed_authorization_form",
                    &unconsumed_authorization
                        .as_ref()
                        .map(SingleUseLifecycleAuthorizationProduct::form_descriptor),
                )
                .finish(),
            Self::PostCustodyIdempotencyStore { disposition, error } => f
                .debug_struct("PostCustodyIdempotencyStore")
                .field("disposition", disposition)
                .field("error", error)
                .finish(),
        }
    }
}

impl Debug for ScheduledTaskErrorVerifiedParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScheduledTaskErrorVerifiedParams")
            .field("operation", &self.operation)
            .field("spec", &self.spec)
            .finish()
    }
}

impl Debug for ScheduledTaskErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let unconsumed_authorization_form = self
            .unconsumed_authorization
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor);
        f.debug_struct("ScheduledTaskErrorConstructorParams")
            .field("operation", &self.operation)
            .field("disposition", &self.disposition)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &unconsumed_authorization_form,
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ScheduledTaskErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.disposition == other.disposition
            && self.cause == other.cause
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ScheduledTaskErrorConstructorParams {}

impl Debug for ScheduledTaskLifecycleErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let unconsumed_authorization_form = self
            .unconsumed_authorization
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor);
        f.debug_struct("ScheduledTaskLifecycleErrorParts")
            .field("operation", &self.operation)
            .field("disposition", &self.disposition)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &unconsumed_authorization_form,
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ScheduledTaskLifecycleErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.disposition == other.disposition
            && self.cause == other.cause
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ScheduledTaskLifecycleErrorParts {}

impl Debug for ScheduledTaskLifecycleErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let unconsumed_authorization_form = self
            .unconsumed_authorization
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor);
        f.debug_struct("ScheduledTaskLifecycleErrorSplit")
            .field(
                "error_without_authorization",
                &self.error_without_authorization,
            )
            .field(
                "unconsumed_authorization_form",
                &unconsumed_authorization_form,
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ScheduledTaskLifecycleErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_authorization == other.error_without_authorization
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ScheduledTaskLifecycleErrorSplit {}

impl Debug for ScheduledTaskErrorConstructionErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScheduledTaskErrorConstructionErrorParts")
            .field("post_custody_disposition", &self.post_custody_disposition)
            .field("operation", &self.operation)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &self.unconsumed_authorization.form_descriptor(),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ScheduledTaskErrorConstructionErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.post_custody_disposition == other.post_custody_disposition
            && self.operation == other.operation
            && self.cause == other.cause
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ScheduledTaskErrorConstructionErrorParts {}

impl ScheduledTaskErrorConstructionError {
    /// Returns the post-custody disposition that refused single-use authorization attachment.
    #[must_use]
    pub const fn post_custody_disposition(&self) -> LifecyclePostCustodyDisposition {
        self.post_custody_disposition
    }

    /// Returns the lifecycle operation supplied to [`super::ScheduledTaskLifecycleError::try_new`].
    #[must_use]
    pub const fn operation(&self) -> LifecycleOperationKind {
        self.operation
    }

    /// Borrows the preserved [`ScheduledTaskErrorCause`] intact on rejected construction.
    #[must_use]
    pub fn cause(&self) -> &ScheduledTaskErrorCause {
        &self.cause
    }

    /// Projects the closed [`LifecycleAuthorizationFormDescriptor`] of the returned unconsumed authorization without reading single-use nonce bytes.
    #[must_use]
    pub const fn unconsumed_authorization_form(&self) -> LifecycleAuthorizationFormDescriptor {
        self.unconsumed_authorization.form_descriptor()
    }

    /// Consumes this construction refusal and moves out the unconsumed [`SingleUseLifecycleAuthorizationProduct`] intact.
    #[must_use]
    pub fn into_unconsumed_authorization(self) -> SingleUseLifecycleAuthorizationProduct {
        self.unconsumed_authorization
    }

    /// Consumes this construction refusal into its full [`ScheduledTaskErrorConstructionErrorParts`].
    #[must_use]
    pub fn into_parts(self) -> ScheduledTaskErrorConstructionErrorParts {
        ScheduledTaskErrorConstructionErrorParts {
            post_custody_disposition: self.post_custody_disposition,
            operation: self.operation,
            cause: self.cause,
            unconsumed_authorization: self.unconsumed_authorization,
        }
    }
}

impl Debug for ScheduledTaskErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScheduledTaskErrorConstructionError")
            .field("post_custody_disposition", &self.post_custody_disposition)
            .field("operation", &self.operation)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &self.unconsumed_authorization_form(),
            )
            .finish()
    }
}

impl Display for ScheduledTaskErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "unconsumed single-use authorization forbidden for post-custody disposition {} on operation {} (source={}({}), unconsumed_authorization=",
            self.post_custody_disposition.name(),
            self.operation.name(),
            self.cause.source_kind().name(),
            self.cause
        )?;
        write_authorization_form(f, self.unconsumed_authorization_form())?;
        f.write_str(")")
    }
}

impl std::error::Error for ScheduledTaskErrorConstructionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        cause_std_error_source(&self.cause)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ScheduledTaskErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.post_custody_disposition == other.post_custody_disposition
            && self.operation == other.operation
            && self.cause == other.cause
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ScheduledTaskErrorConstructionError {}
