//! Cause projections, construction refusal types, and form-descriptor-only `Debug` / test-equality implementations for parameter and decomposition records in [`super`].

use std::fmt::{Debug, Display, Formatter};

use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, SingleUseLifecycleAuthorizationProduct,
};

use super::interface::{
    FromFilesystemErrorParams, FromIdempotencyStoreErrorParams, LaunchdErrorConstructionError,
    LaunchdErrorConstructionReason, LaunchdFailureKind, LaunchdLifecycleErrorCause,
    LaunchdLifecycleErrorConstructorParams, LaunchdLifecycleErrorParts, LaunchdLifecycleErrorSpec,
    LaunchdLocalFailureDetail,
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

pub(super) fn authorization_form_of(
    authorization: &Option<SingleUseLifecycleAuthorizationProduct>,
) -> Option<LifecycleAuthorizationFormDescriptor> {
    authorization
        .as_ref()
        .map(SingleUseLifecycleAuthorizationProduct::form_descriptor)
}

impl LaunchdLifecycleErrorCause {
    /// Returns the closed [`LaunchdFailureKind`] classifying this local or preserved inner cause.
    #[must_use]
    pub const fn failure_kind(&self) -> LaunchdFailureKind {
        match self {
            Self::Local(detail) => detail.kind().into_failure_kind(),
            Self::Filesystem(_) => LaunchdFailureKind::FilesystemInner,
            Self::IdempotencyStore(_) => LaunchdFailureKind::IdempotencyStoreInner,
        }
    }

    /// Borrows the confined [`LaunchdLocalFailureDetail`] when this cause is local.
    #[must_use]
    pub fn local_detail(&self) -> Option<&LaunchdLocalFailureDetail> {
        match self {
            Self::Local(detail) => Some(detail),
            Self::Filesystem(_) | Self::IdempotencyStore(_) => None,
        }
    }

    /// Borrows the preserved inner [`FilesystemError`] unchanged when this cause is `Filesystem`.
    #[must_use]
    pub fn filesystem_error(&self) -> Option<&FilesystemError> {
        match self {
            Self::Filesystem(err) => Some(err.as_ref()),
            Self::Local(_) | Self::IdempotencyStore(_) => None,
        }
    }

    /// Borrows the preserved inner [`IdempotencyStoreError`] unchanged when this cause is `IdempotencyStore`.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::Local(_) | Self::Filesystem(_) => None,
        }
    }
}

impl Display for LaunchdErrorConstructionReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyDiagnosticSummary => {
                f.write_str("launchd diagnostic summary must not be empty")
            }
            Self::DiagnosticSummaryExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "launchd diagnostic summary length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::DiagnosticSummaryContainsControlChars => {
                f.write_str("launchd diagnostic summary must not contain ASCII control characters")
            }
            Self::PostCustodyAuthorizationForbidden { disposition } => write!(
                f,
                "unconsumed single-use authorization forbidden for post-custody disposition {}",
                disposition.name()
            ),
        }
    }
}

impl std::error::Error for LaunchdErrorConstructionReason {}

impl LaunchdErrorConstructionError {
    /// Returns the closed [`LaunchdErrorConstructionReason`] explaining why construction failed.
    #[must_use]
    pub const fn reason(&self) -> LaunchdErrorConstructionReason {
        self.reason
    }

    /// Projects the closed [`LifecycleAuthorizationFormDescriptor`] of any returned unconsumed authorization.
    #[must_use]
    pub fn unconsumed_authorization_form(&self) -> Option<LifecycleAuthorizationFormDescriptor> {
        authorization_form_of(&self.unconsumed_authorization)
    }

    /// Consumes this refusal and moves out any unconsumed [`SingleUseLifecycleAuthorizationProduct`] intact.
    #[must_use]
    pub fn into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct> {
        self.unconsumed_authorization
    }
}

impl Debug for LaunchdErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchdErrorConstructionError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_authorization_form",
                &self.unconsumed_authorization_form(),
            )
            .finish()
    }
}

impl Display for LaunchdErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (unconsumed_authorization=", self.reason)?;
        match self.unconsumed_authorization_form() {
            Some(form) => write_authorization_form(f, form)?,
            None => f.write_str("none")?,
        }
        f.write_str(")")
    }
}

impl std::error::Error for LaunchdErrorConstructionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for LaunchdErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for LaunchdErrorConstructionError {}

impl Debug for LaunchdLifecycleErrorSpec {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreCustody {
                disposition,
                context,
                cause,
                unconsumed_authorization,
            } => f
                .debug_struct("PreCustody")
                .field("disposition", disposition)
                .field("context", context)
                .field("cause", cause)
                .field(
                    "unconsumed_authorization_form",
                    &authorization_form_of(unconsumed_authorization),
                )
                .finish(),
            Self::PostCustody {
                disposition,
                context,
                cause,
            } => f
                .debug_struct("PostCustody")
                .field("disposition", disposition)
                .field("context", context)
                .field("cause", cause)
                .finish(),
        }
    }
}

impl Debug for LaunchdLifecycleErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchdLifecycleErrorConstructorParams")
            .field("disposition", &self.disposition)
            .field("context", &self.context)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &authorization_form_of(&self.unconsumed_authorization),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for LaunchdLifecycleErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.context == other.context
            && self.cause == other.cause
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for LaunchdLifecycleErrorConstructorParams {}

impl Debug for LaunchdLifecycleErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchdLifecycleErrorParts")
            .field("disposition", &self.disposition)
            .field("context", &self.context)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &authorization_form_of(&self.unconsumed_authorization),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for LaunchdLifecycleErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.context == other.context
            && self.cause == other.cause
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for LaunchdLifecycleErrorParts {}

impl Debug for FromFilesystemErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FromFilesystemErrorParams")
            .field("context", &self.context)
            .field("error", &self.error)
            .field(
                "unconsumed_authorization_form",
                &authorization_form_of(&self.unconsumed_authorization),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FromFilesystemErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.context == other.context
            && self.error == other.error
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FromFilesystemErrorParams {}

impl Debug for FromIdempotencyStoreErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FromIdempotencyStoreErrorParams")
            .field("context", &self.context)
            .field("error", &self.error)
            .field(
                "unconsumed_authorization_form",
                &authorization_form_of(&self.unconsumed_authorization),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FromIdempotencyStoreErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.context == other.context
            && self.error == other.error
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FromIdempotencyStoreErrorParams {}
