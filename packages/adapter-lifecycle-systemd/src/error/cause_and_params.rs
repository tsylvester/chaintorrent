//! Cause projections, construction refusal recovery, constructor-parameter diagnostics, and split-output implementations for [`super`].

use std::fmt::{Debug, Display, Formatter};

use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::LifecyclePostCustodyDisposition;

use super::interface::{
    SystemdLifecycleCauseKind, SystemdLifecycleErrorCause, SystemdLifecycleErrorCauseRef,
    SystemdLifecycleErrorConstructionError, SystemdLifecycleErrorConstructorParams,
    SystemdLifecycleErrorSplit,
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

#[cfg(any(test, feature = "test-support"))]
pub(super) fn authorizations_equal(
    lhs: &Option<SingleUseLifecycleAuthorizationProduct>,
    rhs: &Option<SingleUseLifecycleAuthorizationProduct>,
) -> bool {
    lhs == rhs
}

#[cfg(not(any(test, feature = "test-support")))]
pub(super) fn authorizations_equal(
    lhs: &Option<SingleUseLifecycleAuthorizationProduct>,
    rhs: &Option<SingleUseLifecycleAuthorizationProduct>,
) -> bool {
    lhs.as_ref()
        .map(SingleUseLifecycleAuthorizationProduct::form_descriptor)
        == rhs
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor)
}

impl SystemdLifecycleErrorCause {
    /// Returns the closed [`SystemdLifecycleCauseKind`] classifying this cause arm.
    #[must_use]
    pub const fn kind(&self) -> SystemdLifecycleCauseKind {
        match self {
            Self::Supervisor(_) => SystemdLifecycleCauseKind::Supervisor,
            Self::Filesystem(_) => SystemdLifecycleCauseKind::Filesystem,
            Self::IdempotencyStore(_) => SystemdLifecycleCauseKind::IdempotencyStore,
            Self::Declaration(_) => SystemdLifecycleCauseKind::Declaration,
        }
    }

    /// Borrows this cause into a copyable [`SystemdLifecycleErrorCauseRef`].
    #[must_use]
    pub fn as_ref(&self) -> SystemdLifecycleErrorCauseRef<'_> {
        match self {
            Self::Supervisor(failure) => SystemdLifecycleErrorCauseRef::Supervisor(failure),
            Self::Filesystem(err) => SystemdLifecycleErrorCauseRef::Filesystem(err.as_ref()),
            Self::IdempotencyStore(err) => {
                SystemdLifecycleErrorCauseRef::IdempotencyStore(err.as_ref())
            }
            Self::Declaration(err) => SystemdLifecycleErrorCauseRef::Declaration(err.as_ref()),
        }
    }
}

impl Display for SystemdLifecycleErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Supervisor(failure) => write!(f, "{}({failure})", self.kind().name()),
            Self::Filesystem(err) => write!(f, "{}({err})", self.kind().name()),
            Self::IdempotencyStore(err) => write!(f, "{}({err})", self.kind().name()),
            Self::Declaration(err) => write!(f, "{}({err})", self.kind().name()),
        }
    }
}

impl SystemdLifecycleErrorCauseRef<'_> {
    /// Returns the closed [`SystemdLifecycleCauseKind`] classifying this borrowed cause arm.
    #[must_use]
    pub const fn kind(self) -> SystemdLifecycleCauseKind {
        match self {
            Self::Supervisor(_) => SystemdLifecycleCauseKind::Supervisor,
            Self::Filesystem(_) => SystemdLifecycleCauseKind::Filesystem,
            Self::IdempotencyStore(_) => SystemdLifecycleCauseKind::IdempotencyStore,
            Self::Declaration(_) => SystemdLifecycleCauseKind::Declaration,
        }
    }
}

impl SystemdLifecycleErrorConstructionError {
    /// Returns the post-custody disposition that refused single-use authorization attachment.
    #[must_use]
    pub const fn disposition(&self) -> LifecyclePostCustodyDisposition {
        self.disposition
    }

    /// Projects the closed [`LifecycleAuthorizationFormDescriptor`] of the returned unconsumed authorization without reading single-use nonce bytes.
    #[must_use]
    pub const fn unconsumed_authorization_form(&self) -> LifecycleAuthorizationFormDescriptor {
        self.unconsumed_authorization.form_descriptor()
    }

    /// Consumes this refusal and moves out the unconsumed [`SingleUseLifecycleAuthorizationProduct`] intact.
    #[must_use]
    pub fn into_unconsumed_authorization(self) -> SingleUseLifecycleAuthorizationProduct {
        self.unconsumed_authorization
    }
}

impl Debug for SystemdLifecycleErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemdLifecycleErrorConstructionError")
            .field("disposition", &self.disposition)
            .field(
                "unconsumed_authorization_form",
                &self.unconsumed_authorization_form(),
            )
            .finish()
    }
}

impl Display for SystemdLifecycleErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "unconsumed single-use authorization forbidden for post-custody disposition {} (unconsumed_authorization=",
            self.disposition.name()
        )?;
        write_authorization_form(f, self.unconsumed_authorization_form())?;
        f.write_str(")")
    }
}

impl std::error::Error for SystemdLifecycleErrorConstructionError {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SystemdLifecycleErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SystemdLifecycleErrorConstructionError {}

impl Debug for SystemdLifecycleErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let unconsumed_authorization_form = self
            .unconsumed_authorization
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor);
        f.debug_struct("SystemdLifecycleErrorConstructorParams")
            .field("disposition", &self.disposition)
            .field("context", &self.context)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &unconsumed_authorization_form,
            )
            .finish()
    }
}

impl PartialEq for SystemdLifecycleErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.context == other.context
            && self.cause == other.cause
            && authorizations_equal(
                &self.unconsumed_authorization,
                &other.unconsumed_authorization,
            )
    }
}

impl Eq for SystemdLifecycleErrorConstructorParams {}

impl Debug for SystemdLifecycleErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let unconsumed_authorization_form = self
            .unconsumed_authorization
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor);
        f.debug_struct("SystemdLifecycleErrorSplit")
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

impl PartialEq for SystemdLifecycleErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_authorization == other.error_without_authorization
            && authorizations_equal(
                &self.unconsumed_authorization,
                &other.unconsumed_authorization,
            )
    }
}

impl Eq for SystemdLifecycleErrorSplit {}
