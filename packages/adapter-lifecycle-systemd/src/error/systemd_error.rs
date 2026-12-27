//! `SystemdLifecycleError` constructors, projections, inner-source downcasting, single-use extraction, `LifecycleError` conversion, outer equality, secret-free diagnostics, and `std::error::Error` implementations for [`super`].

use std::fmt::{Debug, Display, Formatter};

use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleDeclarationError, LifecycleHostPlatform,
    LifecycleIdentifier, LifecycleOperationKind, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecycleDispositionNarrowing, LifecycleError, LifecycleErrorSpec,
    LifecycleErrorVerifiedParams,
};

use super::cause_and_params::{authorizations_equal, write_authorization_form};
use super::interface::{
    SystemdLifecycleCauseKind, SystemdLifecycleError, SystemdLifecycleErrorCause,
    SystemdLifecycleErrorCauseRef, SystemdLifecycleErrorConstructionError,
    SystemdLifecycleErrorConstructorParams, SystemdLifecycleErrorContext,
    SystemdLifecycleErrorSpec, SystemdLifecycleErrorSplit, SystemdLifecycleErrorTryNewReturn,
    SystemdLifecycleErrorVerifiedParams, SystemdSupervisorFailure,
};

impl SystemdLifecycleError {
    /// Constructs a sealed [`SystemdLifecycleError`] infallibly from a compile-time-verified [`SystemdLifecycleErrorSpec`] (`SI-06@v2`, `IC-03@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-NEW-PRE-CUSTODY, BRANCH-ERROR-INTO-LIFECYCLE-ERROR-PRE-CUSTODY
    /// // Contract: SystemdLifecycleError::new constructs a pre-custody member error that converts cleanly into LifecycleError with downcastable member source.
    /// // Arrange: PreCustody spec with confined supervisor failure and unkeyed mutation context.
    /// // Act: construct SystemdLifecycleError::new and convert via into_lifecycle_error.
    /// // Assert: LifecycleError preserves PreEffectFailure disposition and downcasts back to SystemdLifecycleError with Systemd/Linux identity.
    /// use adapter_lifecycle_systemd::error::{
    ///     SystemdLifecycleError, SystemdLifecycleErrorCause, SystemdLifecycleErrorContext,
    ///     SystemdLifecycleErrorContextParams, SystemdLifecycleErrorSpec,
    ///     SystemdLifecycleErrorVerifiedParams, SystemdLifecycleOperationContext,
    ///     SystemdSupervisorFailure, SystemdSupervisorFailureKind, SystemdSupervisorFailureParams,
    /// };
    /// use lifecycle_port::declaration::{
    ///     LifecycleHostPlatform, LifecycleIdentifier, LifecyclePrimaryMutationOperation,
    /// };
    /// use lifecycle_port::error::{LifecycleDisposition, LifecyclePreCustodyDisposition};
    ///
    /// // Arrange
    /// let context = SystemdLifecycleErrorContext::new(SystemdLifecycleErrorContextParams {
    ///     operation_context: SystemdLifecycleOperationContext::UnkeyedMutation {
    ///         operation: LifecyclePrimaryMutationOperation::StartService,
    ///     },
    ///     optional_privilege_scope: None,
    ///     optional_lock_scope: None,
    ///     optional_unit_name: None,
    /// });
    /// let cause = SystemdLifecycleErrorCause::Supervisor(SystemdSupervisorFailure::new(
    ///     SystemdSupervisorFailureParams {
    ///         kind: SystemdSupervisorFailureKind::SupervisorUnavailable,
    ///         optional_unit_state: None,
    ///         optional_exit_code: None,
    ///     },
    /// ));
    ///
    /// // Act
    /// let error = SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
    ///     spec: SystemdLifecycleErrorSpec::PreCustody {
    ///         disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
    ///         context,
    ///         cause,
    ///         unconsumed_authorization: None,
    ///     },
    /// });
    /// let lifecycle_error = error.into_lifecycle_error();
    /// let downcast = lifecycle_error.downcast_member_source::<SystemdLifecycleError>();
    ///
    /// // Assert
    /// assert_eq!(
    ///     lifecycle_error.disposition(),
    ///     LifecycleDisposition::PreEffectFailure
    /// );
    /// assert_eq!(
    ///     downcast.map(SystemdLifecycleError::member_identifier),
    ///     Some(LifecycleIdentifier::Systemd)
    /// );
    /// assert_eq!(
    ///     downcast.map(SystemdLifecycleError::host_platform),
    ///     Some(LifecycleHostPlatform::Linux)
    /// );
    /// ```
    #[must_use]
    pub fn new(params: SystemdLifecycleErrorVerifiedParams) -> Self {
        match params.spec {
            SystemdLifecycleErrorSpec::PreCustody {
                disposition,
                context,
                cause,
                unconsumed_authorization,
            } => Self {
                disposition: disposition.into_disposition(),
                context,
                cause,
                unconsumed_authorization,
            },
            SystemdLifecycleErrorSpec::PostCustody {
                disposition,
                context,
                cause,
            } => Self {
                disposition: disposition.into_disposition(),
                context,
                cause,
                unconsumed_authorization: None,
            },
        }
    }

    /// Validates boundary constructor parameters, refusing post-custody single-use authorization attachment while returning any rejected authorization by move.
    pub fn try_new(
        params: SystemdLifecycleErrorConstructorParams,
    ) -> SystemdLifecycleErrorTryNewReturn {
        let SystemdLifecycleErrorConstructorParams {
            disposition,
            context,
            cause,
            unconsumed_authorization,
        } = params;
        match unconsumed_authorization {
            None => Ok(Self {
                disposition,
                context,
                cause,
                unconsumed_authorization: None,
            }),
            Some(authorization) => match disposition.into_narrowing() {
                LifecycleDispositionNarrowing::PreCustody(_) => Ok(Self {
                    disposition,
                    context,
                    cause,
                    unconsumed_authorization: Some(authorization),
                }),
                LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition) => {
                    Err(SystemdLifecycleErrorConstructionError {
                        disposition: post_disposition,
                        unconsumed_authorization: authorization,
                    })
                }
            },
        }
    }

    /// Returns the fixed member identifier (`LifecycleIdentifier::Systemd`).
    #[must_use]
    pub const fn member_identifier(&self) -> LifecycleIdentifier {
        self.context.member_identifier()
    }

    /// Returns the fixed host platform (`LifecycleHostPlatform::Linux`).
    #[must_use]
    pub const fn host_platform(&self) -> LifecycleHostPlatform {
        self.context.host_platform()
    }

    /// Returns the closed lifecycle failure disposition.
    #[must_use]
    pub const fn disposition(&self) -> LifecycleDisposition {
        self.disposition
    }

    /// Borrows the non-secret adapter error context.
    #[must_use]
    pub const fn context(&self) -> &SystemdLifecycleErrorContext {
        &self.context
    }

    /// Returns the widened [`LifecycleOperationKind`] from the error context.
    #[must_use]
    pub const fn operation(&self) -> LifecycleOperationKind {
        self.context.operation()
    }

    /// Returns the closed [`SystemdLifecycleCauseKind`] classifying this error's cause.
    #[must_use]
    pub const fn cause_kind(&self) -> SystemdLifecycleCauseKind {
        self.cause.kind()
    }

    /// Borrows this error's cause as a copyable [`SystemdLifecycleErrorCauseRef`].
    #[must_use]
    pub fn cause(&self) -> SystemdLifecycleErrorCauseRef<'_> {
        self.cause.as_ref()
    }

    /// Borrows the confined [`SystemdSupervisorFailure`] when `cause` is `Supervisor`.
    #[must_use]
    pub fn supervisor_failure(&self) -> Option<&SystemdSupervisorFailure> {
        match &self.cause {
            SystemdLifecycleErrorCause::Supervisor(failure) => Some(failure),
            SystemdLifecycleErrorCause::Filesystem(_)
            | SystemdLifecycleErrorCause::IdempotencyStore(_)
            | SystemdLifecycleErrorCause::Declaration(_) => None,
        }
    }

    /// Borrows the preserved inner [`FilesystemError`] when `cause` is `Filesystem`.
    #[must_use]
    pub fn filesystem_error(&self) -> Option<&FilesystemError> {
        match &self.cause {
            SystemdLifecycleErrorCause::Filesystem(err) => Some(err.as_ref()),
            SystemdLifecycleErrorCause::Supervisor(_)
            | SystemdLifecycleErrorCause::IdempotencyStore(_)
            | SystemdLifecycleErrorCause::Declaration(_) => None,
        }
    }

    /// Borrows the preserved inner [`IdempotencyStoreError`] when `cause` is `IdempotencyStore`.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match &self.cause {
            SystemdLifecycleErrorCause::IdempotencyStore(err) => Some(err.as_ref()),
            SystemdLifecycleErrorCause::Supervisor(_)
            | SystemdLifecycleErrorCause::Filesystem(_)
            | SystemdLifecycleErrorCause::Declaration(_) => None,
        }
    }

    /// Borrows the preserved inner [`LifecycleDeclarationError`] when `cause` is `Declaration`.
    #[must_use]
    pub fn declaration_error(&self) -> Option<&LifecycleDeclarationError> {
        match &self.cause {
            SystemdLifecycleErrorCause::Declaration(err) => Some(err.as_ref()),
            SystemdLifecycleErrorCause::Supervisor(_)
            | SystemdLifecycleErrorCause::Filesystem(_)
            | SystemdLifecycleErrorCause::IdempotencyStore(_) => None,
        }
    }

    /// Downcasts the opaque member source inside a preserved inner [`FilesystemError`] by reference.
    #[must_use]
    pub fn downcast_inner_filesystem_member_source<E: std::error::Error + 'static>(
        &self,
    ) -> Option<&E> {
        match &self.cause {
            SystemdLifecycleErrorCause::Filesystem(fs_err) => {
                fs_err.downcast_member_source_ref::<E>()
            }
            SystemdLifecycleErrorCause::Supervisor(_)
            | SystemdLifecycleErrorCause::IdempotencyStore(_)
            | SystemdLifecycleErrorCause::Declaration(_) => None,
        }
    }

    /// Downcasts the opaque member source inside a preserved inner [`IdempotencyStoreError`] by reference.
    #[must_use]
    pub fn downcast_inner_idempotency_store_member_source<E: std::error::Error + 'static>(
        &self,
    ) -> Option<&E> {
        match &self.cause {
            SystemdLifecycleErrorCause::IdempotencyStore(store_err) => {
                store_err.downcast_member_source::<E>()
            }
            SystemdLifecycleErrorCause::Supervisor(_)
            | SystemdLifecycleErrorCause::Filesystem(_)
            | SystemdLifecycleErrorCause::Declaration(_) => None,
        }
    }

    /// Returns whether this error carries an unconsumed single-use lifecycle authorization.
    #[must_use]
    pub const fn has_unconsumed_authorization(&self) -> bool {
        self.unconsumed_authorization.is_some()
    }

    /// Projects the closed [`LifecycleAuthorizationFormDescriptor`] of any unconsumed authorization without reading single-use nonce bytes.
    #[must_use]
    pub const fn unconsumed_authorization_form(
        &self,
    ) -> Option<LifecycleAuthorizationFormDescriptor> {
        match &self.unconsumed_authorization {
            Some(authorization) => Some(authorization.form_descriptor()),
            None => None,
        }
    }

    /// Borrows any unconsumed [`SingleUseLifecycleAuthorizationProduct`] without consuming single-use custody.
    #[must_use]
    pub fn unconsumed_authorization(&self) -> Option<&SingleUseLifecycleAuthorizationProduct> {
        self.unconsumed_authorization.as_ref()
    }

    /// Consumes this error and moves out any unconsumed [`SingleUseLifecycleAuthorizationProduct`] intact.
    #[must_use]
    pub fn into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct> {
        self.unconsumed_authorization
    }

    /// Consumes this error, splitting out any unconsumed [`SingleUseLifecycleAuthorizationProduct`] while retaining the member error intact.
    #[must_use]
    pub fn split_unconsumed_authorization(self) -> SystemdLifecycleErrorSplit {
        let Self {
            disposition,
            context,
            cause,
            unconsumed_authorization,
        } = self;
        SystemdLifecycleErrorSplit {
            error_without_authorization: Self {
                disposition,
                context,
                cause,
                unconsumed_authorization: None,
            },
            unconsumed_authorization,
        }
    }

    /// Converts this member error into [`LifecycleError`], hoisting any pre-custody unconsumed single-use authorization onto `LifecycleError`'s outer recovery slot while keeping `SystemdLifecycleError` downcastable via `LifecycleError::downcast_member_source`.
    #[must_use]
    pub fn into_lifecycle_error(self) -> LifecycleError {
        match self.disposition.into_narrowing() {
            LifecycleDispositionNarrowing::PreCustody(pre_disposition) => {
                let SystemdLifecycleErrorSplit {
                    error_without_authorization,
                    unconsumed_authorization,
                } = self.split_unconsumed_authorization();
                LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: pre_disposition,
                        member_source: Box::new(error_without_authorization),
                        unconsumed_authorization,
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

impl PartialEq for SystemdLifecycleError {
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

impl Eq for SystemdLifecycleError {}

impl Debug for SystemdLifecycleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemdLifecycleError")
            .field("disposition", &self.disposition)
            .field("context", &self.context)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &self.unconsumed_authorization_form(),
            )
            .finish()
    }
}

impl Display for SystemdLifecycleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "member={}, platform={}, disposition={}, context=({}), cause={}, unconsumed_authorization=",
            self.member_identifier().name(),
            self.host_platform().name(),
            self.disposition.name(),
            self.context,
            self.cause
        )?;
        match self.unconsumed_authorization_form() {
            None => f.write_str("none"),
            Some(form) => write_authorization_form(f, form),
        }
    }
}

impl std::error::Error for SystemdLifecycleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            SystemdLifecycleErrorCause::Supervisor(_) => None,
            SystemdLifecycleErrorCause::Filesystem(err) => Some(err.as_ref()),
            SystemdLifecycleErrorCause::IdempotencyStore(err) => Some(err.as_ref()),
            SystemdLifecycleErrorCause::Declaration(err) => Some(err.as_ref()),
        }
    }
}
