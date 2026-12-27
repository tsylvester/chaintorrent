//! Constructors, projections, single-use extraction/splitting, [`LifecycleError`] conversion, equality, secret-free `Debug`/`Display`, and `std::error::Error` implementations for [`WindowsServiceLifecycleError`] in [`super`].

use std::fmt::{Debug, Display, Formatter};

use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleHostPlatform, LifecycleIdentifier,
    LifecycleOperationKind, LifecyclePrivilegeScope, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecycleDispositionNarrowing, LifecycleError, LifecycleErrorSpec,
    LifecycleErrorVerifiedParams,
};

use crate::declaration::WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS;

use super::construction::{unconsumed_authorizations_equal, write_authorization_form};
use super::identifiers::{map_filesystem_disposition, map_idempotency_store_disposition};
use super::interface::{
    WindowsServiceErrorCause, WindowsServiceErrorCauseKind, WindowsServiceErrorCauseRef,
    WindowsServiceErrorConstructionReason, WindowsServiceLifecycleError,
    WindowsServiceLifecycleErrorConstructionError, WindowsServiceLifecycleErrorConstructorParams,
    WindowsServiceLifecycleErrorSpec, WindowsServiceLifecycleErrorSplit,
    WindowsServiceLifecycleErrorTryNewReturn, WindowsServiceLifecycleErrorVerifiedParams,
    WindowsServiceSupervisorFailureKind,
};

const fn bytes_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut idx: usize = 0;
    while idx < lhs.len() {
        if lhs[idx] != rhs[idx] {
            return false;
        }
        idx = idx.saturating_add(1);
    }
    true
}

impl WindowsServiceLifecycleError {
    /// Constructs a sealed [`WindowsServiceLifecycleError`] infallibly from a compile-time-verified [`WindowsServiceLifecycleErrorSpec`] (`SI-06@v2`, `IC-03@v2`).
    #[must_use]
    pub fn new(params: WindowsServiceLifecycleErrorVerifiedParams) -> Self {
        match params.spec {
            WindowsServiceLifecycleErrorSpec::PreCustodySupervisor {
                operation,
                disposition,
                failure_kind,
                win32_status_code,
                unconsumed_authorization,
            } => Self {
                operation,
                disposition: disposition.into_disposition(),
                cause: WindowsServiceErrorCause::Supervisor {
                    failure_kind,
                    win32_status_code,
                },
                unconsumed_authorization,
            },
            WindowsServiceLifecycleErrorSpec::PostCustodySupervisor {
                operation,
                disposition,
                failure_kind,
                win32_status_code,
            } => Self {
                operation,
                disposition: disposition.into_disposition(),
                cause: WindowsServiceErrorCause::Supervisor {
                    failure_kind,
                    win32_status_code,
                },
                unconsumed_authorization: None,
            },
            WindowsServiceLifecycleErrorSpec::InnerFilesystem { operation, source } => {
                let disposition = map_filesystem_disposition(source.disposition());
                Self {
                    operation,
                    disposition,
                    cause: WindowsServiceErrorCause::Filesystem(source),
                    unconsumed_authorization: None,
                }
            }
            WindowsServiceLifecycleErrorSpec::InnerIdempotencyStore { operation, source } => {
                let disposition = map_idempotency_store_disposition(source.disposition());
                Self {
                    operation,
                    disposition,
                    cause: WindowsServiceErrorCause::IdempotencyStore(source),
                    unconsumed_authorization: None,
                }
            }
        }
    }

    /// Validates boundary assembly of `(operation, disposition, cause, unconsumed_authorization)` and returns all move-only inputs intact on refusal (`SI-06@v2`, `IC-03@v2`, `XA-04`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-TRY-NEW-VALID, BRANCH-ERROR-EXTRACT-AND-SPLIT-AUTHORIZATION
    /// // Contract: WindowsServiceLifecycleError::try_new admits valid pre-custody supervisor errors and split_unconsumed_authorization separates the outer error cleanly.
    /// // Arrange: WindowsServiceLifecycleErrorConstructorParams for PreEffectFailure on StartService with ScmDatabaseLocked and None authorization.
    /// // Act: construct via try_new and split via split_unconsumed_authorization.
    /// // Assert: try_new returns Ok, disposition is PreEffectFailure, and split preserves operation with None authorization.
    /// use adapter_lifecycle_windows_service::error::{
    ///     WindowsServiceErrorCause, WindowsServiceLifecycleError,
    ///     WindowsServiceLifecycleErrorConstructionError,
    ///     WindowsServiceLifecycleErrorConstructorParams, WindowsServiceSupervisorFailureKind,
    /// };
    /// use lifecycle_port::declaration::LifecycleOperationKind;
    /// use lifecycle_port::error::LifecycleDisposition;
    ///
    /// // Arrange
    /// let params = WindowsServiceLifecycleErrorConstructorParams {
    ///     operation: LifecycleOperationKind::StartService,
    ///     disposition: LifecycleDisposition::PreEffectFailure,
    ///     cause: WindowsServiceErrorCause::Supervisor {
    ///         failure_kind: WindowsServiceSupervisorFailureKind::ScmDatabaseLocked,
    ///         win32_status_code: Some(1055),
    ///     },
    ///     unconsumed_authorization: None,
    /// };
    ///
    /// // Act
    /// let error = WindowsServiceLifecycleError::try_new(params)?;
    /// let split = error.split_unconsumed_authorization();
    ///
    /// // Assert
    /// assert_eq!(
    ///     split.error_without_authorization.disposition(),
    ///     LifecycleDisposition::PreEffectFailure
    /// );
    /// assert_eq!(
    ///     split.error_without_authorization.operation(),
    ///     LifecycleOperationKind::StartService
    /// );
    /// assert!(split.unconsumed_authorization.is_none());
    /// # Ok::<(), WindowsServiceLifecycleErrorConstructionError>(())
    /// ```
    pub fn try_new(
        params: WindowsServiceLifecycleErrorConstructorParams,
    ) -> WindowsServiceLifecycleErrorTryNewReturn {
        let WindowsServiceLifecycleErrorConstructorParams {
            operation,
            disposition,
            cause,
            unconsumed_authorization,
        } = params;

        match &cause {
            WindowsServiceErrorCause::Supervisor { .. } => {}
            WindowsServiceErrorCause::Filesystem(source) => {
                let expected = map_filesystem_disposition(source.disposition());
                if disposition != expected {
                    return Err(WindowsServiceLifecycleErrorConstructionError {
                        reason:
                            WindowsServiceErrorConstructionReason::InnerFilesystemDispositionMismatch {
                                expected,
                                actual: disposition,
                            },
                        cause,
                        unconsumed_authorization,
                    });
                }
            }
            WindowsServiceErrorCause::IdempotencyStore(source) => {
                let expected = map_idempotency_store_disposition(source.disposition());
                if disposition != expected {
                    return Err(WindowsServiceLifecycleErrorConstructionError {
                        reason:
                            WindowsServiceErrorConstructionReason::InnerIdempotencyDispositionMismatch {
                                expected,
                                actual: disposition,
                            },
                        cause,
                        unconsumed_authorization,
                    });
                }
            }
        }

        if let LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition) =
            disposition.into_narrowing()
            && unconsumed_authorization.is_some()
        {
            return Err(WindowsServiceLifecycleErrorConstructionError {
                reason: WindowsServiceErrorConstructionReason::PostCustodyAuthorizationForbidden {
                    disposition: post_disposition,
                },
                cause,
                unconsumed_authorization,
            });
        }

        Ok(Self {
            operation,
            disposition,
            cause,
            unconsumed_authorization,
        })
    }

    /// Returns the fixed [`LifecycleIdentifier::WindowsService`] member identifier.
    #[must_use]
    pub const fn member_identifier(&self) -> LifecycleIdentifier {
        LifecycleIdentifier::WindowsService
    }

    /// Returns the fixed [`LifecycleHostPlatform::Windows`] host platform.
    #[must_use]
    pub const fn host_platform(&self) -> LifecycleHostPlatform {
        LifecycleHostPlatform::Windows
    }

    /// Returns the fixed [`LifecyclePrivilegeScope::SystemElevated`] privilege scope.
    #[must_use]
    pub const fn privilege_scope(&self) -> LifecyclePrivilegeScope {
        LifecyclePrivilegeScope::SystemElevated
    }

    /// Returns the [`LifecycleOperationKind`] attempted when this failure occurred.
    #[must_use]
    pub const fn operation(&self) -> LifecycleOperationKind {
        self.operation
    }

    /// Returns `true` when `self.operation` belongs to [`WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS`].
    #[must_use]
    pub const fn operation_may_repeat_after_crash(&self) -> bool {
        let target_name = self.operation.name().as_bytes();
        let mut idx: usize = 0;
        while idx < WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS.len() {
            let candidate_name = WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS[idx]
                .into_operation_kind()
                .name()
                .as_bytes();
            if bytes_eq(target_name, candidate_name) {
                return true;
            }
            idx = idx.saturating_add(1);
        }
        false
    }

    /// Returns the closed concrete-independent [`LifecycleDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> LifecycleDisposition {
        self.disposition
    }

    /// Returns the closed [`WindowsServiceErrorCauseKind`] classifying the underlying cause.
    #[must_use]
    pub const fn cause_kind(&self) -> WindowsServiceErrorCauseKind {
        self.cause.kind()
    }

    /// Borrows the underlying cause without cloning inner family errors.
    #[must_use]
    pub fn cause(&self) -> WindowsServiceErrorCauseRef<'_> {
        self.cause.as_ref()
    }

    /// Returns the local [`WindowsServiceSupervisorFailureKind`] when `self.cause` is `Supervisor`.
    #[must_use]
    pub const fn supervisor_failure_kind(&self) -> Option<WindowsServiceSupervisorFailureKind> {
        match self.cause {
            WindowsServiceErrorCause::Supervisor { failure_kind, .. } => Some(failure_kind),
            WindowsServiceErrorCause::Filesystem(_)
            | WindowsServiceErrorCause::IdempotencyStore(_) => None,
        }
    }

    /// Returns the optional secret-free numeric Win32 status code when `self.cause` is `Supervisor`.
    #[must_use]
    pub const fn win32_status_code(&self) -> Option<u32> {
        match self.cause {
            WindowsServiceErrorCause::Supervisor {
                win32_status_code, ..
            } => win32_status_code,
            WindowsServiceErrorCause::Filesystem(_)
            | WindowsServiceErrorCause::IdempotencyStore(_) => None,
        }
    }

    /// Borrows the preserved inner [`FilesystemError`] unchanged when `self.cause` is `Filesystem`.
    #[must_use]
    pub fn filesystem_error(&self) -> Option<&FilesystemError> {
        match &self.cause {
            WindowsServiceErrorCause::Filesystem(source) => Some(source.as_ref()),
            WindowsServiceErrorCause::Supervisor { .. }
            | WindowsServiceErrorCause::IdempotencyStore(_) => None,
        }
    }

    /// Borrows the preserved inner [`IdempotencyStoreError`] unchanged when `self.cause` is `IdempotencyStore`.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match &self.cause {
            WindowsServiceErrorCause::IdempotencyStore(source) => Some(source.as_ref()),
            WindowsServiceErrorCause::Supervisor { .. }
            | WindowsServiceErrorCause::Filesystem(_) => None,
        }
    }

    /// Returns `true` when an unconsumed move-only single-use lifecycle authorization is attached.
    #[must_use]
    pub const fn has_unconsumed_authorization(&self) -> bool {
        self.unconsumed_authorization.is_some()
    }

    /// Projects the closed [`LifecycleAuthorizationFormDescriptor`] without reading single-use nonce bytes.
    #[must_use]
    pub fn unconsumed_authorization_form(&self) -> Option<LifecycleAuthorizationFormDescriptor> {
        self.unconsumed_authorization
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor)
    }

    /// Borrows the attached unconsumed [`SingleUseLifecycleAuthorizationProduct`] without consuming custody.
    #[must_use]
    pub fn unconsumed_authorization(&self) -> Option<&SingleUseLifecycleAuthorizationProduct> {
        self.unconsumed_authorization.as_ref()
    }

    /// Consumes this error and moves out the optional unconsumed [`SingleUseLifecycleAuthorizationProduct`] intact.
    #[must_use]
    pub fn into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct> {
        self.unconsumed_authorization
    }

    /// Consumes this error, lifting any unconsumed single-use authorization out by move while retaining `operation`, `disposition`, and `cause`.
    #[must_use]
    pub fn split_unconsumed_authorization(self) -> WindowsServiceLifecycleErrorSplit {
        let Self {
            operation,
            disposition,
            cause,
            unconsumed_authorization,
        } = self;
        WindowsServiceLifecycleErrorSplit {
            error_without_authorization: Self {
                operation,
                disposition,
                cause,
                unconsumed_authorization: None,
            },
            unconsumed_authorization,
        }
    }

    /// Converts this member error into [`LifecycleError`], lifting pre-custody single-use authorization onto `LifecycleError` and boxing the member error as opaque `member_source`.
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

impl PartialEq for WindowsServiceLifecycleError {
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

impl Eq for WindowsServiceLifecycleError {}

impl Debug for WindowsServiceLifecycleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsServiceLifecycleError")
            .field("member", &self.member_identifier())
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

impl Display for WindowsServiceLifecycleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "member={}, operation={}, disposition={}, cause={}(",
            self.member_identifier().name(),
            self.operation.name(),
            self.disposition.name(),
            self.cause.kind().name(),
        )?;
        match &self.cause {
            WindowsServiceErrorCause::Supervisor {
                failure_kind,
                win32_status_code: Some(code),
            } => write!(f, "{},win32_status_code={}", failure_kind.name(), code)?,
            WindowsServiceErrorCause::Supervisor {
                failure_kind,
                win32_status_code: None,
            } => f.write_str(failure_kind.name())?,
            WindowsServiceErrorCause::Filesystem(source) => write!(f, "{source}")?,
            WindowsServiceErrorCause::IdempotencyStore(source) => write!(f, "{source}")?,
        }
        f.write_str("), unconsumed_authorization=")?;
        match self.unconsumed_authorization_form() {
            Some(form) => write_authorization_form(f, form),
            None => f.write_str("none"),
        }
    }
}

impl std::error::Error for WindowsServiceLifecycleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            WindowsServiceErrorCause::Supervisor { .. } => None,
            WindowsServiceErrorCause::Filesystem(source) => Some(source.as_ref()),
            WindowsServiceErrorCause::IdempotencyStore(source) => Some(source.as_ref()),
        }
    }
}
