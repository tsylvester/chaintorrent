//! Construction-reason `Display`, descriptor-only `Debug`, equality, recovery accessors, and `std::error::Error` implementations for construction-parameter, construction-refusal, and split types in [`super`].

use std::fmt::{Debug, Display, Formatter};

use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, SingleUseLifecycleAuthorizationProduct,
};

use super::interface::{
    WindowsServiceErrorCauseKind, WindowsServiceErrorConstructionReason,
    WindowsServiceLifecycleErrorConstructionError, WindowsServiceLifecycleErrorConstructionParts,
    WindowsServiceLifecycleErrorConstructorParams, WindowsServiceLifecycleErrorSplit,
};

#[cfg(any(test, feature = "test-support"))]
pub(super) fn unconsumed_authorizations_equal(
    lhs: &Option<SingleUseLifecycleAuthorizationProduct>,
    rhs: &Option<SingleUseLifecycleAuthorizationProduct>,
) -> bool {
    lhs == rhs
}

#[cfg(not(any(test, feature = "test-support")))]
pub(super) fn unconsumed_authorizations_equal(
    lhs: &Option<SingleUseLifecycleAuthorizationProduct>,
    rhs: &Option<SingleUseLifecycleAuthorizationProduct>,
) -> bool {
    lhs.as_ref()
        .map(SingleUseLifecycleAuthorizationProduct::form_descriptor)
        == rhs
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor)
}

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

impl Display for WindowsServiceErrorConstructionReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PostCustodyAuthorizationForbidden { disposition } => write!(
                f,
                "unconsumed single-use authorization forbidden for post-custody disposition {}",
                disposition.name()
            ),
            Self::InnerFilesystemDispositionMismatch { expected, actual } => write!(
                f,
                "inner filesystem disposition {} disagreed with outer disposition {}",
                expected.name(),
                actual.name()
            ),
            Self::InnerIdempotencyDispositionMismatch { expected, actual } => write!(
                f,
                "inner idempotency-store disposition {} disagreed with outer disposition {}",
                expected.name(),
                actual.name()
            ),
        }
    }
}

impl Debug for WindowsServiceLifecycleErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let unconsumed_authorization_form = self
            .unconsumed_authorization
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor);
        f.debug_struct("WindowsServiceLifecycleErrorConstructorParams")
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
impl PartialEq for WindowsServiceLifecycleErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.disposition == other.disposition
            && self.cause == other.cause
            && unconsumed_authorizations_equal(
                &self.unconsumed_authorization,
                &other.unconsumed_authorization,
            )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for WindowsServiceLifecycleErrorConstructorParams {}

impl Debug for WindowsServiceLifecycleErrorConstructionParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let unconsumed_authorization_form = self
            .unconsumed_authorization
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor);
        f.debug_struct("WindowsServiceLifecycleErrorConstructionParts")
            .field("reason", &self.reason)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &unconsumed_authorization_form,
            )
            .finish()
    }
}

impl PartialEq for WindowsServiceLifecycleErrorConstructionParts {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.cause == other.cause
            && unconsumed_authorizations_equal(
                &self.unconsumed_authorization,
                &other.unconsumed_authorization,
            )
    }
}

impl Eq for WindowsServiceLifecycleErrorConstructionParts {}

impl WindowsServiceLifecycleErrorConstructionError {
    /// Returns the closed [`WindowsServiceErrorConstructionReason`] explaining why construction was refused.
    #[must_use]
    pub const fn reason(&self) -> WindowsServiceErrorConstructionReason {
        self.reason
    }

    /// Returns the closed [`WindowsServiceErrorCauseKind`] of the preserved cause.
    #[must_use]
    pub const fn cause_kind(&self) -> WindowsServiceErrorCauseKind {
        self.cause.kind()
    }

    /// Projects the optional [`LifecycleAuthorizationFormDescriptor`] without reading single-use nonce bytes.
    #[must_use]
    pub fn unconsumed_authorization_form(&self) -> Option<LifecycleAuthorizationFormDescriptor> {
        self.unconsumed_authorization
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor)
    }

    /// Consumes this construction refusal and moves out the optional unconsumed [`SingleUseLifecycleAuthorizationProduct`] intact.
    #[must_use]
    pub fn into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct> {
        self.unconsumed_authorization
    }

    /// Consumes this construction refusal and returns all move-only inputs intact.
    #[must_use]
    pub fn into_parts(self) -> WindowsServiceLifecycleErrorConstructionParts {
        WindowsServiceLifecycleErrorConstructionParts {
            reason: self.reason,
            cause: self.cause,
            unconsumed_authorization: self.unconsumed_authorization,
        }
    }
}

impl Debug for WindowsServiceLifecycleErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsServiceLifecycleErrorConstructionError")
            .field("reason", &self.reason)
            .field("cause_kind", &self.cause_kind())
            .field(
                "unconsumed_authorization_form",
                &self.unconsumed_authorization_form(),
            )
            .finish()
    }
}

impl Display for WindowsServiceLifecycleErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (cause={}, unconsumed_authorization=",
            self.reason,
            self.cause.kind().name()
        )?;
        match self.unconsumed_authorization_form() {
            Some(form) => write_authorization_form(f, form)?,
            None => f.write_str("none")?,
        }
        f.write_str(")")
    }
}

impl std::error::Error for WindowsServiceLifecycleErrorConstructionError {}

impl PartialEq for WindowsServiceLifecycleErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.cause == other.cause
            && unconsumed_authorizations_equal(
                &self.unconsumed_authorization,
                &other.unconsumed_authorization,
            )
    }
}

impl Eq for WindowsServiceLifecycleErrorConstructionError {}

impl Debug for WindowsServiceLifecycleErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let unconsumed_authorization_form = self
            .unconsumed_authorization
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor);
        f.debug_struct("WindowsServiceLifecycleErrorSplit")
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

impl PartialEq for WindowsServiceLifecycleErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_authorization == other.error_without_authorization
            && unconsumed_authorizations_equal(
                &self.unconsumed_authorization,
                &other.unconsumed_authorization,
            )
    }
}

impl Eq for WindowsServiceLifecycleErrorSplit {}
