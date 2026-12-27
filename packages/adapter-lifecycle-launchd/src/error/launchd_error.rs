//! Constructors, projections, safe recovery-action mapping, consuming extractors, `LifecycleError` conversion, equality, secret-free diagnostics, and `std::error::Error` implementations for [`LaunchdLifecycleError`].

use std::fmt::{Debug, Display, Formatter};

use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleIdentifier,
    SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecycleDispositionNarrowing, LifecycleError, LifecycleErrorSpec,
    LifecycleErrorVerifiedParams, LifecycleRecoveryAction,
};

use super::construction_and_params::{authorization_form_of, write_authorization_form};
use super::interface::{
    FromFilesystemErrorParams, FromIdempotencyStoreErrorParams, LAUNCHD_ADAPTER_IDENTIFIER,
    LAUNCHD_ERROR_CAPABILITY_NAME, LaunchdErrorConstructionError, LaunchdErrorConstructionReason,
    LaunchdErrorContext, LaunchdFailureKind, LaunchdLifecycleError, LaunchdLifecycleErrorCause,
    LaunchdLifecycleErrorConstructorParams, LaunchdLifecycleErrorParts, LaunchdLifecycleErrorSpec,
    LaunchdLifecycleErrorTryNewReturn, LaunchdLifecycleErrorVerifiedParams,
    LaunchdLocalFailureDetail,
};
use super::{map_filesystem_disposition, map_idempotency_store_disposition};

impl LaunchdLifecycleError {
    /// Constructs a validated [`LaunchdLifecycleError`] infallibly from a closed invariant-preserving [`LaunchdLifecycleErrorSpec`].
    #[must_use]
    pub fn new(params: LaunchdLifecycleErrorVerifiedParams) -> Self {
        match params.spec {
            LaunchdLifecycleErrorSpec::PreCustody {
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
            LaunchdLifecycleErrorSpec::PostCustody {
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

    /// Validates disposition and single-use custody invariants at a boundary, preserving any refused authorization by move.
    pub fn try_new(
        params: LaunchdLifecycleErrorConstructorParams,
    ) -> LaunchdLifecycleErrorTryNewReturn {
        match (
            params.disposition.into_narrowing(),
            params.unconsumed_authorization,
        ) {
            (
                LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition),
                Some(authorization),
            ) => Err(LaunchdErrorConstructionError {
                reason: LaunchdErrorConstructionReason::PostCustodyAuthorizationForbidden {
                    disposition: post_disposition,
                },
                unconsumed_authorization: Some(authorization),
            }),
            (LifecycleDispositionNarrowing::PreCustody(_), unconsumed_authorization) => Ok(Self {
                disposition: params.disposition,
                context: params.context,
                cause: params.cause,
                unconsumed_authorization,
            }),
            (LifecycleDispositionNarrowing::AfterCustodyHandoff(_), None) => Ok(Self {
                disposition: params.disposition,
                context: params.context,
                cause: params.cause,
                unconsumed_authorization: None,
            }),
        }
    }

    /// Lifts an inner [`FilesystemError`] unchanged into [`LaunchdLifecycleError`], enforcing post-custody single-use invariants.
    pub fn try_from_filesystem_error(
        params: FromFilesystemErrorParams,
    ) -> LaunchdLifecycleErrorTryNewReturn {
        let disposition = map_filesystem_disposition(params.error.disposition());
        Self::try_new(LaunchdLifecycleErrorConstructorParams {
            disposition,
            context: params.context,
            cause: LaunchdLifecycleErrorCause::Filesystem(Box::new(params.error)),
            unconsumed_authorization: params.unconsumed_authorization,
        })
    }

    /// Lifts an inner [`IdempotencyStoreError`] unchanged into [`LaunchdLifecycleError`], enforcing post-custody single-use invariants.
    pub fn try_from_idempotency_store_error(
        params: FromIdempotencyStoreErrorParams,
    ) -> LaunchdLifecycleErrorTryNewReturn {
        let disposition = map_idempotency_store_disposition(params.error.disposition());
        Self::try_new(LaunchdLifecycleErrorConstructorParams {
            disposition,
            context: params.context,
            cause: LaunchdLifecycleErrorCause::IdempotencyStore(Box::new(params.error)),
            unconsumed_authorization: params.unconsumed_authorization,
        })
    }

    /// Returns the canonical capability identifier (`"lifecycle"`).
    #[must_use]
    pub const fn capability_name(&self) -> &'static str {
        LAUNCHD_ERROR_CAPABILITY_NAME
    }

    /// Returns the canonical lifecycle member identifier (`LifecycleIdentifier::Launchd`).
    #[must_use]
    pub const fn member_identifier(&self) -> LifecycleIdentifier {
        LAUNCHD_ADAPTER_IDENTIFIER
    }

    /// Returns the concrete-independent lifecycle failure disposition.
    #[must_use]
    pub const fn disposition(&self) -> LifecycleDisposition {
        self.disposition
    }

    /// Returns the closed [`LaunchdFailureKind`] classifying this error's cause.
    #[must_use]
    pub const fn failure_kind(&self) -> LaunchdFailureKind {
        self.cause.failure_kind()
    }

    /// Borrows the validated operation and custody context.
    #[must_use]
    pub const fn context(&self) -> &LaunchdErrorContext {
        &self.context
    }

    /// Borrows the closed local or preserved inner cause.
    #[must_use]
    pub const fn cause(&self) -> &LaunchdLifecycleErrorCause {
        &self.cause
    }

    /// Borrows the confined [`LaunchdLocalFailureDetail`] when the cause is local.
    #[must_use]
    pub fn local_detail(&self) -> Option<&LaunchdLocalFailureDetail> {
        self.cause.local_detail()
    }

    /// Borrows the preserved inner [`FilesystemError`] when the cause is `Filesystem`.
    #[must_use]
    pub fn filesystem_error(&self) -> Option<&FilesystemError> {
        self.cause.filesystem_error()
    }

    /// Borrows the preserved inner [`IdempotencyStoreError`] when the cause is `IdempotencyStore`.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        self.cause.idempotency_store_error()
    }

    /// Reports whether an unconsumed single-use lifecycle authorization is held for recovery.
    #[must_use]
    pub const fn has_unconsumed_authorization(&self) -> bool {
        self.unconsumed_authorization.is_some()
    }

    /// Projects the closed [`LifecycleAuthorizationFormDescriptor`] of any held unconsumed authorization.
    #[must_use]
    pub fn unconsumed_authorization_form(&self) -> Option<LifecycleAuthorizationFormDescriptor> {
        authorization_form_of(&self.unconsumed_authorization)
    }

    /// Borrows any held unconsumed [`SingleUseLifecycleAuthorizationProduct`] without consuming custody.
    #[must_use]
    pub const fn unconsumed_authorization(
        &self,
    ) -> Option<&SingleUseLifecycleAuthorizationProduct> {
        self.unconsumed_authorization.as_ref()
    }

    /// Returns the deterministic safe [`LifecycleRecoveryAction`] for this `(disposition, failure_kind)` pair (`XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> LifecycleRecoveryAction {
        match (self.disposition, self.cause.failure_kind()) {
            (_, LaunchdFailureKind::LockContention) => {
                LifecycleRecoveryAction::AwaitOrReconcileLiveLease
            }
            (_, LaunchdFailureKind::PlistSerialization | LaunchdFailureKind::UnitNotFound) => {
                LifecycleRecoveryAction::SupplyAcceptedLifecycleForm
            }
            (LifecycleDisposition::ValueRefusal, _) => {
                LifecycleRecoveryAction::SupplyAcceptedLifecycleForm
            }
            (LifecycleDisposition::PreEffectFailure, _) => {
                LifecycleRecoveryAction::RetryPreEffectLifecycleCall
            }
            (LifecycleDisposition::SettledPostEffectFailure, _) => {
                LifecycleRecoveryAction::InspectObservedServiceSettlement
            }
            (LifecycleDisposition::AmbiguousInFlightFailure, _) => {
                LifecycleRecoveryAction::AwaitOrReconcileLiveLease
            }
        }
    }

    /// Consumes this error and moves out any unconsumed [`SingleUseLifecycleAuthorizationProduct`].
    #[must_use]
    pub fn into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct> {
        self.unconsumed_authorization
    }

    /// Consumes this error and decomposes it by value into [`LaunchdLifecycleErrorParts`].
    #[must_use]
    pub fn into_parts(self) -> LaunchdLifecycleErrorParts {
        LaunchdLifecycleErrorParts {
            disposition: self.disposition,
            context: self.context,
            cause: self.cause,
            unconsumed_authorization: self.unconsumed_authorization,
        }
    }

    /// Converts this member error infallibly into [`LifecycleError`], hoisting any unconsumed authorization while boxing the stripped member error as downcastable opaque source.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-NEW-VERIFIED, BRANCH-ERROR-INTO-LIFECYCLE-ERROR-PRE-CUSTODY, BRANCH-ERROR-INTO-LIFECYCLE-ERROR-POST-CUSTODY
    /// // Contract: LaunchdLifecycleError::into_lifecycle_error boxes self as a downcastable member source on LifecycleError for both pre-custody and post-custody dispositions.
    /// // Arrange: one PreEffectFailure and one AmbiguousInFlightFailure LaunchdLifecycleError over local supervisor failures.
    /// // Act: convert both into LifecycleError via into_lifecycle_error and downcast via downcast_member_source::<LaunchdLifecycleError>().
    /// // Assert: both downcast back to &LaunchdLifecycleError with matching dispositions and recovery actions.
    /// use adapter_lifecycle_launchd::error::{
    ///     LaunchdErrorContext, LaunchdErrorContextParams, LaunchdLifecycleError,
    ///     LaunchdLifecycleErrorCause, LaunchdLifecycleErrorSpec, LaunchdLifecycleErrorVerifiedParams,
    ///     LaunchdLocalFailureDetail, LaunchdLocalFailureKind, LaunchdLocalFailureNewParams,
    ///     LaunchdSupervisorPhase,
    /// };
    /// use lifecycle_port::declaration::{
    ///     LifecycleLockScope, LifecycleOperationKind, LifecyclePrivilegeScope,
    /// };
    /// use lifecycle_port::error::{
    ///     LifecycleDisposition, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
    /// };
    ///
    /// // Arrange
    /// let context = LaunchdErrorContext::new(LaunchdErrorContextParams {
    ///     operation: LifecycleOperationKind::StartService,
    ///     privilege_scope: LifecyclePrivilegeScope::UserPersistent,
    ///     lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
    ///     unit_name: None,
    ///     fencing_token: None,
    /// });
    /// let detail = LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
    ///     kind: LaunchdLocalFailureKind::SupervisorTimeout,
    ///     phase: LaunchdSupervisorPhase::DomainControl,
    ///     exit_code: None,
    /// });
    /// let pre_err = LaunchdLifecycleError::new(LaunchdLifecycleErrorVerifiedParams {
    ///     spec: LaunchdLifecycleErrorSpec::PreCustody {
    ///         disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
    ///         context: context.clone(),
    ///         cause: LaunchdLifecycleErrorCause::Local(detail.clone()),
    ///         unconsumed_authorization: None,
    ///     },
    /// });
    /// let post_err = LaunchdLifecycleError::new(LaunchdLifecycleErrorVerifiedParams {
    ///     spec: LaunchdLifecycleErrorSpec::PostCustody {
    ///         disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
    ///         context,
    ///         cause: LaunchdLifecycleErrorCause::Local(detail),
    ///     },
    /// });
    ///
    /// // Act
    /// let pre_family = pre_err.into_lifecycle_error();
    /// let post_family = post_err.into_lifecycle_error();
    ///
    /// // Assert
    /// assert_eq!(
    ///     pre_family
    ///         .downcast_member_source::<LaunchdLifecycleError>()
    ///         .map(LaunchdLifecycleError::disposition),
    ///     Some(LifecycleDisposition::PreEffectFailure)
    /// );
    /// assert_eq!(
    ///     post_family
    ///         .downcast_member_source::<LaunchdLifecycleError>()
    ///         .map(LaunchdLifecycleError::disposition),
    ///     Some(LifecycleDisposition::AmbiguousInFlightFailure)
    /// );
    /// assert!(!post_family.has_unconsumed_authorization());
    /// ```
    #[must_use]
    pub fn into_lifecycle_error(self) -> LifecycleError {
        match self.disposition.into_narrowing() {
            LifecycleDispositionNarrowing::PreCustody(pre_disposition) => {
                let unconsumed_authorization = self.unconsumed_authorization;
                let stripped = Self {
                    disposition: self.disposition,
                    context: self.context,
                    cause: self.cause,
                    unconsumed_authorization: None,
                };
                LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: pre_disposition,
                        member_source: Box::new(stripped),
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

impl PartialEq for LaunchdLifecycleError {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        let authorizations_equal = self.unconsumed_authorization == other.unconsumed_authorization;
        #[cfg(not(any(test, feature = "test-support")))]
        let authorizations_equal =
            self.unconsumed_authorization_form() == other.unconsumed_authorization_form();
        self.disposition == other.disposition
            && self.context == other.context
            && self.cause == other.cause
            && authorizations_equal
    }
}

impl Eq for LaunchdLifecycleError {}

impl Debug for LaunchdLifecycleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchdLifecycleError")
            .field("capability", &self.capability_name())
            .field("member", &self.member_identifier())
            .field("disposition", &self.disposition)
            .field("failure_kind", &self.failure_kind())
            .field("context", &self.context)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &self.unconsumed_authorization_form(),
            )
            .field("recovery_action", &self.recovery_action())
            .finish()
    }
}

impl Display for LaunchdLifecycleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "capability={}, member={}, disposition={}, failure_kind={}, context=({}), unconsumed_authorization=",
            self.capability_name(),
            self.member_identifier().name(),
            self.disposition.name(),
            self.failure_kind().name(),
            self.context
        )?;
        match self.unconsumed_authorization_form() {
            Some(form) => write_authorization_form(f, form)?,
            None => f.write_str("none")?,
        }
        write!(f, ", recovery_action={}", self.recovery_action().name())
    }
}

impl std::error::Error for LaunchdLifecycleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            LaunchdLifecycleErrorCause::Local(_) => None,
            LaunchdLifecycleErrorCause::Filesystem(err) => Some(err.as_ref()),
            LaunchdLifecycleErrorCause::IdempotencyStore(err) => Some(err.as_ref()),
        }
    }
}
