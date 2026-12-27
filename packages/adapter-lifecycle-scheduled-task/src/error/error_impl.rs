//! Constructors, projections, single-use extraction/splitting, infallible [`LifecycleError`] conversion, equality, secret-free diagnostics, and `std::error::Error` implementations for [`ScheduledTaskLifecycleError`] in [`super`].

use std::fmt::{Debug, Display, Formatter};

use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleHostPlatform, LifecycleIdentifier,
    LifecycleLockScope, LifecycleOperationKind, LifecyclePrivilegeScope,
    SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecycleDispositionNarrowing, LifecycleError, LifecycleErrorSpec,
    LifecycleErrorVerifiedParams,
};

use super::cause_and_parts::{cause_std_error_source, write_authorization_form};
use super::interface::{
    ScheduledTaskErrorCause, ScheduledTaskErrorConstructionError,
    ScheduledTaskErrorConstructorParams, ScheduledTaskErrorSpec, ScheduledTaskErrorVerifiedParams,
    ScheduledTaskFailureSourceKind, ScheduledTaskLifecycleError, ScheduledTaskLifecycleErrorParts,
    ScheduledTaskLifecycleErrorSplit, ScheduledTaskLifecycleErrorTryNewReturn,
    ScheduledTaskSupervisorFailureKind,
};

impl ScheduledTaskLifecycleError {
    /// Constructs a sealed [`ScheduledTaskLifecycleError`] infallibly from a closed compile-time-verified [`ScheduledTaskErrorSpec`].
    #[must_use]
    pub fn new(params: ScheduledTaskErrorVerifiedParams) -> Self {
        let ScheduledTaskErrorVerifiedParams { operation, spec } = params;
        match spec {
            ScheduledTaskErrorSpec::PreCustodySupervisor {
                disposition,
                failure_kind,
                unconsumed_authorization,
            } => Self {
                operation,
                disposition: disposition.into_disposition(),
                cause: ScheduledTaskErrorCause::Supervisor { failure_kind },
                unconsumed_authorization,
            },
            ScheduledTaskErrorSpec::PostCustodySupervisor {
                disposition,
                failure_kind,
            } => Self {
                operation,
                disposition: disposition.into_disposition(),
                cause: ScheduledTaskErrorCause::Supervisor { failure_kind },
                unconsumed_authorization: None,
            },
            ScheduledTaskErrorSpec::PreCustodyFilesystem {
                disposition,
                error,
                unconsumed_authorization,
            } => Self {
                operation,
                disposition: disposition.into_disposition(),
                cause: ScheduledTaskErrorCause::Filesystem(error),
                unconsumed_authorization,
            },
            ScheduledTaskErrorSpec::PostCustodyFilesystem { disposition, error } => Self {
                operation,
                disposition: disposition.into_disposition(),
                cause: ScheduledTaskErrorCause::Filesystem(error),
                unconsumed_authorization: None,
            },
            ScheduledTaskErrorSpec::PreCustodyIdempotencyStore {
                disposition,
                error,
                unconsumed_authorization,
            } => Self {
                operation,
                disposition: disposition.into_disposition(),
                cause: ScheduledTaskErrorCause::IdempotencyStore(error),
                unconsumed_authorization,
            },
            ScheduledTaskErrorSpec::PostCustodyIdempotencyStore { disposition, error } => Self {
                operation,
                disposition: disposition.into_disposition(),
                cause: ScheduledTaskErrorCause::IdempotencyStore(error),
                unconsumed_authorization: None,
            },
        }
    }

    /// Validates boundary constructor parameters, refusing post-custody single-use authorization attachment while returning any rejected authorization and inner error intact by move.
    pub fn try_new(
        params: ScheduledTaskErrorConstructorParams,
    ) -> ScheduledTaskLifecycleErrorTryNewReturn {
        let ScheduledTaskErrorConstructorParams {
            operation,
            disposition,
            cause,
            unconsumed_authorization,
        } = params;
        match unconsumed_authorization {
            None => Ok(Self {
                operation,
                disposition,
                cause,
                unconsumed_authorization: None,
            }),
            Some(authorization) => match disposition.into_narrowing() {
                LifecycleDispositionNarrowing::PreCustody(_) => Ok(Self {
                    operation,
                    disposition,
                    cause,
                    unconsumed_authorization: Some(authorization),
                }),
                LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition) => {
                    Err(ScheduledTaskErrorConstructionError {
                        post_custody_disposition: post_disposition,
                        operation,
                        cause,
                        unconsumed_authorization: authorization,
                    })
                }
            },
        }
    }

    /// Returns the fixed lifecycle member identifier ([`LifecycleIdentifier::ScheduledTask`]).
    #[must_use]
    pub const fn identifier(&self) -> LifecycleIdentifier {
        LifecycleIdentifier::ScheduledTask
    }

    /// Returns the fixed host platform ([`LifecycleHostPlatform::Windows`]).
    #[must_use]
    pub const fn host_platform(&self) -> LifecycleHostPlatform {
        LifecycleHostPlatform::Windows
    }

    /// Returns the fixed privilege scope ([`LifecyclePrivilegeScope::UserPersistent`]).
    #[must_use]
    pub const fn privilege_scope(&self) -> LifecyclePrivilegeScope {
        LifecyclePrivilegeScope::UserPersistent
    }

    /// Returns the fixed single-instance lock scope ([`LifecycleLockScope::UserPrincipalSingleInstance`]).
    #[must_use]
    pub const fn lock_scope(&self) -> LifecycleLockScope {
        LifecycleLockScope::UserPrincipalSingleInstance
    }

    /// Returns the lifecycle operation executing when this failure occurred.
    #[must_use]
    pub const fn operation(&self) -> LifecycleOperationKind {
        self.operation
    }

    /// Returns the closed concrete-independent [`LifecycleDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> LifecycleDisposition {
        self.disposition
    }

    /// Classifies whether this failure originated in the local Windows Task Scheduler supervisor, inner `filesystem-port`, or inner `idempotency-store-port`.
    #[must_use]
    pub const fn source_kind(&self) -> ScheduledTaskFailureSourceKind {
        self.cause.source_kind()
    }

    /// Borrows this error's closed [`ScheduledTaskErrorCause`].
    #[must_use]
    pub fn cause(&self) -> &ScheduledTaskErrorCause {
        &self.cause
    }

    /// Returns the local Windows Task Scheduler supervisor failure kind when this error originated in the supervisor.
    #[must_use]
    pub const fn supervisor_failure_kind(&self) -> Option<ScheduledTaskSupervisorFailureKind> {
        self.cause.supervisor_failure_kind()
    }

    /// Borrows the preserved inner [`FilesystemError`] unchanged when this error originated in `filesystem-port`.
    #[must_use]
    pub fn filesystem_error(&self) -> Option<&FilesystemError> {
        self.cause.filesystem_error()
    }

    /// Borrows the preserved inner [`IdempotencyStoreError`] unchanged when this error originated in `idempotency-store-port`.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        self.cause.idempotency_store_error()
    }

    /// Returns `true` when an unconsumed single-use lifecycle authorization is carried for pre-custody recovery.
    #[must_use]
    pub const fn has_unconsumed_authorization(&self) -> bool {
        self.unconsumed_authorization.is_some()
    }

    /// Projects the closed [`LifecycleAuthorizationFormDescriptor`] of any carried unconsumed authorization without consuming custody.
    #[must_use]
    pub const fn unconsumed_authorization_form(
        &self,
    ) -> Option<LifecycleAuthorizationFormDescriptor> {
        match &self.unconsumed_authorization {
            Some(authorization) => Some(authorization.form_descriptor()),
            None => None,
        }
    }

    /// Borrows any carried unconsumed [`SingleUseLifecycleAuthorizationProduct`] without consuming custody.
    #[must_use]
    pub const fn unconsumed_authorization(
        &self,
    ) -> Option<&SingleUseLifecycleAuthorizationProduct> {
        self.unconsumed_authorization.as_ref()
    }

    /// Consumes this error and moves out any carried unconsumed [`SingleUseLifecycleAuthorizationProduct`] intact.
    #[must_use]
    pub fn into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct> {
        self.unconsumed_authorization
    }

    /// Consumes this error into its full [`ScheduledTaskLifecycleErrorParts`] without copying or consuming single-use custody.
    #[must_use]
    pub fn into_parts(self) -> ScheduledTaskLifecycleErrorParts {
        ScheduledTaskLifecycleErrorParts {
            operation: self.operation,
            disposition: self.disposition,
            cause: self.cause,
            unconsumed_authorization: self.unconsumed_authorization,
        }
    }

    /// Consumes this error, moving any unconsumed single-use authorization out while keeping identical `(operation, disposition, cause)` in `error_without_authorization`.
    #[must_use]
    pub fn split_unconsumed_authorization(self) -> ScheduledTaskLifecycleErrorSplit {
        let Self {
            operation,
            disposition,
            cause,
            unconsumed_authorization,
        } = self;
        ScheduledTaskLifecycleErrorSplit {
            error_without_authorization: Self {
                operation,
                disposition,
                cause,
                unconsumed_authorization: None,
            },
            unconsumed_authorization,
        }
    }

    /// Converts infallibly into [`LifecycleError`], hoisting any pre-custody unconsumed single-use authorization while carrying the remaining [`ScheduledTaskLifecycleError`] unchanged as `LifecycleError`'s uniquely owned opaque `MemberSource`.
    #[must_use]
    pub fn into_lifecycle_error(self) -> LifecycleError {
        match self.disposition.into_narrowing() {
            LifecycleDispositionNarrowing::PreCustody(pre_disposition) => {
                let split = self.split_unconsumed_authorization();
                LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: pre_disposition,
                        member_source: Box::new(split.error_without_authorization),
                        unconsumed_authorization: split.unconsumed_authorization,
                    },
                })
            }
            LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition) => {
                LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PostCustodyMemberSource {
                        disposition: post_disposition,
                        member_source: Box::new(self),
                    },
                })
            }
        }
    }
}

impl PartialEq for ScheduledTaskLifecycleError {
    fn eq(&self, other: &Self) -> bool {
        let outer_matches = self.operation == other.operation
            && self.disposition == other.disposition
            && self.cause == other.cause;
        if !outer_matches {
            return false;
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            self.unconsumed_authorization == other.unconsumed_authorization
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            self.unconsumed_authorization_form() == other.unconsumed_authorization_form()
        }
    }
}

impl Eq for ScheduledTaskLifecycleError {}

impl Debug for ScheduledTaskLifecycleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScheduledTaskLifecycleError")
            .field("identifier", &self.identifier())
            .field("operation", &self.operation)
            .field("disposition", &self.disposition)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &self.unconsumed_authorization_form(),
            )
            .finish()
    }
}

impl Display for ScheduledTaskLifecycleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "adapter={} operation={} disposition={} source={}({}) unconsumed_authorization=",
            self.identifier().name(),
            self.operation.name(),
            self.disposition.name(),
            self.source_kind().name(),
            self.cause
        )?;
        match self.unconsumed_authorization_form() {
            Some(form) => write_authorization_form(f, form),
            None => f.write_str("none"),
        }
    }
}

impl std::error::Error for ScheduledTaskLifecycleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        cause_std_error_source(&self.cause)
    }
}
