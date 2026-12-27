//! Public closed-set identifiers, cause sum, compile-time-verified error specification, boundary constructor parameters, decomposition records, construction refusal, and uniquely owned [`ScheduledTaskLifecycleError`] surface for [`super`].

use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use lifecycle_port::declaration::{LifecycleOperationKind, SingleUseLifecycleAuthorizationProduct};
use lifecycle_port::error::{
    LifecycleDisposition, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

/// Closed identifier naming every text-admitted identifier domain in [`super`] for typed boundary refusals.
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: ScheduledTaskErrorDomain maps all four closed domains to canonical snake-case spellings, admits known names, and refuses unknown names with UnknownIdentifierName.
/// // Arrange: ScheduledTaskErrorDomain::ALL and an unrecognized spelling "unknown_domain".
/// // Act: project name() and Display, re-admit each variant via try_from_name, and refuse the unknown spelling.
/// // Assert: spellings match the four canonical domain names, known names round-trip, and the unknown spelling returns UnknownIdentifierName with domain Domain.
/// use adapter_lifecycle_scheduled_task::error::{
///     ScheduledTaskErrorDomain, ScheduledTaskErrorIdentifierError,
/// };
///
/// // Arrange
/// let all = ScheduledTaskErrorDomain::ALL;
///
/// // Act
/// let names: Vec<&'static str> = all.iter().map(|domain| domain.name()).collect();
/// let refused = ScheduledTaskErrorDomain::try_from_name("unknown_domain");
///
/// // Assert
/// assert_eq!(
///     names,
///     vec![
///         "domain",
///         "supervisor_failure_kind",
///         "failure_source_kind",
///         "inner_port_kind",
///     ]
/// );
/// for domain in all {
///     assert_eq!(domain.to_string(), domain.name());
///     assert_eq!(ScheduledTaskErrorDomain::try_from_name(domain.name()), Ok(domain));
/// }
/// assert_eq!(
///     refused,
///     Err(ScheduledTaskErrorIdentifierError::UnknownIdentifierName {
///         domain: ScheduledTaskErrorDomain::Domain,
///         unrecognized_name: "unknown_domain".to_owned(),
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScheduledTaskErrorDomain {
    /// [`ScheduledTaskErrorDomain`] itself (`"domain"`).
    Domain,
    /// [`ScheduledTaskSupervisorFailureKind`] (`"supervisor_failure_kind"`).
    SupervisorFailureKind,
    /// [`ScheduledTaskFailureSourceKind`] (`"failure_source_kind"`).
    FailureSourceKind,
    /// [`ScheduledTaskInnerPortKind`] (`"inner_port_kind"`).
    InnerPortKind,
}

/// Two-arm boundary text-admission return type for [`ScheduledTaskErrorDomain`].
pub type ScheduledTaskErrorDomainAdmissionReturn =
    Result<ScheduledTaskErrorDomain, ScheduledTaskErrorIdentifierError>;

/// Closed classification of local Windows Task Scheduler supervisor faults without exposing vendor handles, `HRESULT` codes, or raw OS error strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScheduledTaskSupervisorFailureKind {
    /// Task Scheduler rejected the rendered task definition before registration (`"task_definition_rejected"`).
    TaskDefinitionRejected,
    /// User-persistent privilege scope was denied by the local host policy (`"privilege_scope_denied"`).
    PrivilegeScopeDenied,
    /// Single-instance user-principal lock contention blocked task mutation (`"lock_contention"`).
    LockContention,
    /// Target scheduled task was not registered in the Task Scheduler folder (`"task_not_registered"`).
    TaskNotRegistered,
    /// Local Windows Task Scheduler supervisor service was unavailable (`"supervisor_unavailable"`).
    SupervisorUnavailable,
    /// Configured supervisor operation deadline elapsed before completion (`"supervisor_deadline_elapsed"`).
    SupervisorDeadlineElapsed,
    /// Local Task Scheduler supervisor returned a malformed or unexpected protocol response (`"supervisor_protocol_fault"`).
    SupervisorProtocolFault,
    /// Post-effect observed scheduled task state diverged from the requested transition (`"post_effect_state_divergence"`).
    PostEffectStateDivergence,
}

/// Two-arm boundary text-admission return type for [`ScheduledTaskSupervisorFailureKind`].
pub type ScheduledTaskSupervisorFailureKindAdmissionReturn =
    Result<ScheduledTaskSupervisorFailureKind, ScheduledTaskErrorIdentifierError>;

/// Closed identifier classifying whether a [`ScheduledTaskLifecycleError`] originated in the local Windows Task Scheduler supervisor, inner `filesystem-port`, or inner `idempotency-store-port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScheduledTaskFailureSourceKind {
    /// Local Windows Task Scheduler supervisor fault (`"supervisor"`).
    Supervisor,
    /// Preserved inner `filesystem-port` error (`"filesystem"`).
    Filesystem,
    /// Preserved inner `idempotency-store-port` error (`"idempotency_store"`).
    IdempotencyStore,
}

/// Two-arm boundary text-admission return type for [`ScheduledTaskFailureSourceKind`].
pub type ScheduledTaskFailureSourceKindAdmissionReturn =
    Result<ScheduledTaskFailureSourceKind, ScheduledTaskErrorIdentifierError>;

/// Closed identifier naming the inner port family whose error is preserved unchanged inside [`ScheduledTaskErrorCause`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScheduledTaskInnerPortKind {
    /// Inner `filesystem-port` family (`"filesystem"`).
    Filesystem,
    /// Inner `idempotency-store-port` family (`"idempotency_store"`).
    IdempotencyStore,
}

/// Two-arm boundary text-admission return type for [`ScheduledTaskInnerPortKind`].
pub type ScheduledTaskInnerPortKindAdmissionReturn =
    Result<ScheduledTaskInnerPortKind, ScheduledTaskErrorIdentifierError>;

/// Secret-free uniquely owned boundary text-admission error returned by identifier `try_from_name` parsers in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduledTaskErrorIdentifierError {
    /// Boundary text did not match any closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain whose closed spelling table was consulted.
        domain: ScheduledTaskErrorDomain,
        /// Unrecognized boundary spelling that failed admission.
        unrecognized_name: String,
    },
}

/// Move-only closed member error cause confining local Windows Task Scheduler faults and preserving inner `FilesystemError` and `IdempotencyStoreError` unchanged.
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-CAUSE-PROJECTIONS-AND-DIAGNOSTICS
/// // Contract: ScheduledTaskErrorCause projects exact closed source_kind and typed references and formats secret-free Display text.
/// // Arrange: a Supervisor cause with LockContention.
/// // Act: project source_kind(), supervisor_failure_kind(), filesystem_error(), idempotency_store_error(), and Display.
/// // Assert: source_kind is Supervisor, supervisor_failure_kind is Some(LockContention), inner port accessors are None, and Display equals "lock_contention".
/// use adapter_lifecycle_scheduled_task::error::{
///     ScheduledTaskErrorCause, ScheduledTaskFailureSourceKind, ScheduledTaskSupervisorFailureKind,
/// };
///
/// // Arrange
/// let cause = ScheduledTaskErrorCause::Supervisor {
///     failure_kind: ScheduledTaskSupervisorFailureKind::LockContention,
/// };
///
/// // Act
/// let source_kind = cause.source_kind();
/// let supervisor_kind = cause.supervisor_failure_kind();
/// let display = cause.to_string();
///
/// // Assert
/// assert_eq!(source_kind, ScheduledTaskFailureSourceKind::Supervisor);
/// assert_eq!(
///     supervisor_kind,
///     Some(ScheduledTaskSupervisorFailureKind::LockContention)
/// );
/// assert!(cause.filesystem_error().is_none());
/// assert!(cause.idempotency_store_error().is_none());
/// assert_eq!(display, "lock_contention");
/// ```
pub enum ScheduledTaskErrorCause {
    /// Local Windows Task Scheduler failure confined to a closed identifier.
    Supervisor {
        /// Closed local Task Scheduler supervisor failure classification.
        failure_kind: ScheduledTaskSupervisorFailureKind,
    },
    /// Inner [`FilesystemError`] preserved unchanged via uniquely owned [`Box`].
    Filesystem(Box<FilesystemError>),
    /// Inner [`IdempotencyStoreError`] preserved unchanged via uniquely owned [`Box`].
    IdempotencyStore(Box<IdempotencyStoreError>),
}

/// Move-only compile-time-verified specification making post-custody single-use authorization attachment unrepresentable in [`ScheduledTaskLifecycleError::new`].
pub enum ScheduledTaskErrorSpec {
    /// Pre-custody local Windows Task Scheduler supervisor failure optionally carrying an unconsumed single-use authorization.
    PreCustodySupervisor {
        /// Narrowed pre-custody failure disposition.
        disposition: LifecyclePreCustodyDisposition,
        /// Closed local Task Scheduler supervisor failure classification.
        failure_kind: ScheduledTaskSupervisorFailureKind,
        /// Optional unconsumed single-use lifecycle authorization recovered by move.
        unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    },
    /// Post-custody local Windows Task Scheduler supervisor failure with zero unconsumed single-use authorization.
    PostCustodySupervisor {
        /// Narrowed post-custody failure disposition.
        disposition: LifecyclePostCustodyDisposition,
        /// Closed local Task Scheduler supervisor failure classification.
        failure_kind: ScheduledTaskSupervisorFailureKind,
    },
    /// Pre-custody inner `filesystem-port` failure optionally carrying an unconsumed single-use authorization.
    PreCustodyFilesystem {
        /// Narrowed pre-custody failure disposition.
        disposition: LifecyclePreCustodyDisposition,
        /// Preserved inner [`FilesystemError`] moved unchanged.
        error: Box<FilesystemError>,
        /// Optional unconsumed single-use lifecycle authorization recovered by move.
        unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    },
    /// Post-custody inner `filesystem-port` failure with zero unconsumed single-use authorization.
    PostCustodyFilesystem {
        /// Narrowed post-custody failure disposition.
        disposition: LifecyclePostCustodyDisposition,
        /// Preserved inner [`FilesystemError`] moved unchanged.
        error: Box<FilesystemError>,
    },
    /// Pre-custody inner `idempotency-store-port` failure optionally carrying an unconsumed single-use authorization.
    PreCustodyIdempotencyStore {
        /// Narrowed pre-custody failure disposition.
        disposition: LifecyclePreCustodyDisposition,
        /// Preserved inner [`IdempotencyStoreError`] moved unchanged.
        error: Box<IdempotencyStoreError>,
        /// Optional unconsumed single-use lifecycle authorization recovered by move.
        unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    },
    /// Post-custody inner `idempotency-store-port` failure with zero unconsumed single-use authorization.
    PostCustodyIdempotencyStore {
        /// Narrowed post-custody failure disposition.
        disposition: LifecyclePostCustodyDisposition,
        /// Preserved inner [`IdempotencyStoreError`] moved unchanged.
        error: Box<IdempotencyStoreError>,
    },
}

/// Move-only compile-time-verified parameters for infallible [`ScheduledTaskLifecycleError::new`].
pub struct ScheduledTaskErrorVerifiedParams {
    /// Lifecycle operation executing when the failure occurred.
    pub operation: LifecycleOperationKind,
    /// Closed invariant-preserving error specification.
    pub spec: ScheduledTaskErrorSpec,
}

/// Move-only boundary constructor parameters for fallible [`ScheduledTaskLifecycleError::try_new`].
pub struct ScheduledTaskErrorConstructorParams {
    /// Lifecycle operation executing when the failure occurred.
    pub operation: LifecycleOperationKind,
    /// Failure disposition classifying pre-custody vs post-custody state.
    pub disposition: LifecycleDisposition,
    /// Closed supervisor or inner-port error cause.
    pub cause: ScheduledTaskErrorCause,
    /// Optional unconsumed single-use lifecycle authorization (admitted solely on pre-custody dispositions).
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Move-only full consuming decomposition of [`ScheduledTaskLifecycleError`] returned by [`ScheduledTaskLifecycleError::into_parts`].
pub struct ScheduledTaskLifecycleErrorParts {
    /// Lifecycle operation executing when the failure occurred.
    pub operation: LifecycleOperationKind,
    /// Failure disposition classifying pre-custody vs post-custody state.
    pub disposition: LifecycleDisposition,
    /// Closed supervisor or inner-port error cause.
    pub cause: ScheduledTaskErrorCause,
    /// Optional unconsumed single-use lifecycle authorization moved out intact.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Move-only split decomposition separating any unconsumed single-use authorization from the remaining [`ScheduledTaskLifecycleError`].
pub struct ScheduledTaskLifecycleErrorSplit {
    /// Remaining [`ScheduledTaskLifecycleError`] with identical `(operation, disposition, cause)` and `unconsumed_authorization: None`.
    pub error_without_authorization: ScheduledTaskLifecycleError,
    /// Optional unconsumed single-use lifecycle authorization moved out intact.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Move-only full consuming decomposition of [`ScheduledTaskErrorConstructionError`] returned by [`ScheduledTaskErrorConstructionError::into_parts`].
pub struct ScheduledTaskErrorConstructionErrorParts {
    /// Post-custody disposition that refused single-use authorization attachment.
    pub post_custody_disposition: LifecyclePostCustodyDisposition,
    /// Lifecycle operation supplied to [`ScheduledTaskLifecycleError::try_new`].
    pub operation: LifecycleOperationKind,
    /// Closed supervisor or inner-port cause preserved intact on rejection.
    pub cause: ScheduledTaskErrorCause,
    /// Non-optional unconsumed single-use lifecycle authorization returned by move.
    pub unconsumed_authorization: SingleUseLifecycleAuthorizationProduct,
}

/// Move-only boundary construction refusal returned by [`ScheduledTaskLifecycleError::try_new`] when a post-custody disposition is paired with an unconsumed single-use authorization.
pub struct ScheduledTaskErrorConstructionError {
    pub(super) post_custody_disposition: LifecyclePostCustodyDisposition,
    pub(super) operation: LifecycleOperationKind,
    pub(super) cause: ScheduledTaskErrorCause,
    pub(super) unconsumed_authorization: SingleUseLifecycleAuthorizationProduct,
}

/// Two-arm boundary constructor return type for [`ScheduledTaskLifecycleError::try_new`].
pub type ScheduledTaskLifecycleErrorTryNewReturn =
    Result<ScheduledTaskLifecycleError, ScheduledTaskErrorConstructionError>;

/// Uniquely owned thread-safe member error for `adapter-lifecycle-scheduled-task` (`LifecycleIdentifier::ScheduledTask`, `LifecycleHostPlatform::Windows`, `LifecyclePrivilegeScope::UserPersistent`, `LifecycleLockScope::UserPrincipalSingleInstance`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-NEW-VERIFIED, BRANCH-ERROR-PROJECTIONS, BRANCH-INTO-LIFECYCLE-ERROR-PRE-CUSTODY
/// // Contract: ScheduledTaskLifecycleError::new constructs a sealed pre-custody error whose projections report fixed Windows Task Scheduler identity constants and whose into_lifecycle_error preserves downcastable member source.
/// // Arrange: ScheduledTaskErrorVerifiedParams with PreCustodySupervisor and SupervisorUnavailable.
/// // Act: construct ScheduledTaskLifecycleError::new, project fixed identity metadata, and convert via into_lifecycle_error.
/// // Assert: identity accessors match ScheduledTask/Windows/UserPersistent/UserPrincipalSingleInstance, source_kind is Supervisor, and LifecycleError::downcast_member_source recovers the exact ScheduledTaskLifecycleError.
/// use adapter_lifecycle_scheduled_task::error::{
///     ScheduledTaskErrorSpec, ScheduledTaskErrorVerifiedParams, ScheduledTaskFailureSourceKind,
///     ScheduledTaskLifecycleError, ScheduledTaskSupervisorFailureKind,
/// };
/// use lifecycle_port::declaration::{
///     LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope, LifecycleOperationKind,
///     LifecyclePrivilegeScope,
/// };
/// use lifecycle_port::error::{LifecycleDisposition, LifecyclePreCustodyDisposition};
///
/// // Arrange
/// let params = ScheduledTaskErrorVerifiedParams {
///     operation: LifecycleOperationKind::InstallService,
///     spec: ScheduledTaskErrorSpec::PreCustodySupervisor {
///         disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
///         failure_kind: ScheduledTaskSupervisorFailureKind::SupervisorUnavailable,
///         unconsumed_authorization: None,
///     },
/// };
///
/// // Act
/// let error = ScheduledTaskLifecycleError::new(params);
/// let identifier = error.identifier();
/// let host_platform = error.host_platform();
/// let privilege_scope = error.privilege_scope();
/// let lock_scope = error.lock_scope();
/// let source_kind = error.source_kind();
/// let lifecycle_error = error.into_lifecycle_error();
///
/// // Assert
/// assert_eq!(identifier, LifecycleIdentifier::ScheduledTask);
/// assert_eq!(host_platform, LifecycleHostPlatform::Windows);
/// assert_eq!(privilege_scope, LifecyclePrivilegeScope::UserPersistent);
/// assert_eq!(lock_scope, LifecycleLockScope::UserPrincipalSingleInstance);
/// assert_eq!(source_kind, ScheduledTaskFailureSourceKind::Supervisor);
/// assert_eq!(lifecycle_error.disposition(), LifecycleDisposition::PreEffectFailure);
/// let downcast = lifecycle_error.downcast_member_source::<ScheduledTaskLifecycleError>();
/// assert!(downcast.is_some());
/// if let Some(recovered) = downcast {
///     assert_eq!(recovered.operation(), LifecycleOperationKind::InstallService);
///     assert_eq!(
///         recovered.supervisor_failure_kind(),
///         Some(ScheduledTaskSupervisorFailureKind::SupervisorUnavailable)
///     );
/// }
/// ```
pub struct ScheduledTaskLifecycleError {
    pub(super) operation: LifecycleOperationKind,
    pub(super) disposition: LifecycleDisposition,
    pub(super) cause: ScheduledTaskErrorCause,
    pub(super) unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}
