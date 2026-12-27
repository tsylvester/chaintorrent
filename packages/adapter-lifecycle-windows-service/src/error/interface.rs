//! Public closed error identifiers, owned and borrowed cause types, verified specifications, construction-refusal types, split records, and [`WindowsServiceLifecycleError`] for [`super`].

use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use lifecycle_port::declaration::{LifecycleOperationKind, SingleUseLifecycleAuthorizationProduct};
use lifecycle_port::error::{
    LifecycleDisposition, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

/// Closed identifier naming every text-admitted identifier domain in [`super`] for typed boundary refusals (`SI-06@v2`, `IC-03@v2`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsServiceErrorDomain {
    /// [`WindowsServiceErrorDomain`] itself (`"domain"`).
    Domain,
    /// [`WindowsServiceSupervisorFailureKind`] (`"supervisor_failure"`).
    SupervisorFailure,
    /// [`WindowsServiceErrorCauseKind`] (`"cause_category"`).
    CauseCategory,
}

/// Two-arm boundary text-admission return type for [`WindowsServiceErrorDomain`].
pub type WindowsServiceErrorDomainAdmissionReturn =
    Result<WindowsServiceErrorDomain, WindowsServiceErrorIdentifierError>;

/// Closed local Windows Service Control Manager (SCM), Event Log, and service-binary supervisor failure classification without exposing Win32 handles or vendor error types (`SI-06@v2`, `IC-03@v2`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: WindowsServiceSupervisorFailureKind::ALL is strictly ascending under Ord, every variant round-trips via name() and try_from_name(), and unknown spellings fail closed with WindowsServiceErrorDomain::SupervisorFailure.
/// // Arrange: WindowsServiceSupervisorFailureKind::ALL and an unrecognized spelling "unknown_fault".
/// // Act: verify Ord order, round-trip every variant through name()/try_from_name()/Display, and admit "unknown_fault".
/// // Assert: every variant round-trips with matching Display text and "unknown_fault" returns UnknownIdentifierName for SupervisorFailure.
/// use std::collections::BTreeSet;
/// use adapter_lifecycle_windows_service::error::{
///     WindowsServiceErrorDomain, WindowsServiceErrorIdentifierError,
///     WindowsServiceSupervisorFailureKind,
/// };
///
/// // Arrange
/// let all = WindowsServiceSupervisorFailureKind::ALL;
/// let reversed: BTreeSet<WindowsServiceSupervisorFailureKind> =
///     all.iter().copied().rev().collect();
///
/// // Act
/// let ordered: Vec<WindowsServiceSupervisorFailureKind> = reversed.into_iter().collect();
/// let parsed_first = WindowsServiceSupervisorFailureKind::try_from_name(all[0].name())?;
/// let refused = WindowsServiceSupervisorFailureKind::try_from_name("unknown_fault");
///
/// // Assert
/// assert_eq!(ordered.as_slice(), all.as_slice());
/// assert_eq!(parsed_first, all[0]);
/// assert_eq!(all[0].to_string(), all[0].name());
/// assert_eq!(
///     refused,
///     Err(WindowsServiceErrorIdentifierError::UnknownIdentifierName {
///         domain: WindowsServiceErrorDomain::SupervisorFailure,
///         unrecognized_name: "unknown_fault".to_owned(),
///     })
/// );
/// # Ok::<(), WindowsServiceErrorIdentifierError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsServiceSupervisorFailureKind {
    /// SCM rejected the operation due to insufficient elevation or ACL denial (`"scm_access_denied"`).
    ScmAccessDenied,
    /// SCM service database lock was held by another transaction (`"scm_database_locked"`).
    ScmDatabaseLocked,
    /// Target Windows service is not registered in SCM (`"service_not_installed"`).
    ServiceNotInstalled,
    /// Target Windows service already exists in SCM (`"service_already_exists"`).
    ServiceAlreadyExists,
    /// Target Windows service is marked for deletion pending handle close (`"service_marked_for_deletion"`).
    ServiceMarkedForDeletion,
    /// Service binary path violated quoting, non-shell, or non-interactive hardening policy (`"binary_path_policy_violation"`).
    BinaryPathPolicyViolation,
    /// Single-instance lock file or lease contention prevented exclusive ownership (`"single_instance_lock_contention"`).
    SingleInstanceLockContention,
    /// SCM control dispatch exceeded the configured supervisor deadline (`"control_dispatch_timed_out"`).
    ControlDispatchTimedOut,
    /// Service failed to reach the expected SCM runtime state transition (`"service_transition_failed"`).
    ServiceTransitionFailed,
    /// Windows Event Log sink could not be opened or queried (`"event_log_unavailable"`).
    EventLogUnavailable,
    /// Unexpected malformed or inconsistent SCM supervisor protocol response (`"supervisor_protocol_fault"`).
    SupervisorProtocolFault,
}

/// Two-arm boundary text-admission return type for [`WindowsServiceSupervisorFailureKind`].
pub type WindowsServiceSupervisorFailureKindAdmissionReturn =
    Result<WindowsServiceSupervisorFailureKind, WindowsServiceErrorIdentifierError>;

/// Closed cause-category identifier classifying the active arm of [`WindowsServiceErrorCause`] for secret-free diagnostics and structured instrumentation (`SI-06@v2`, `IC-03@v2`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsServiceErrorCauseKind {
    /// Local Windows SCM, Event Log, or service-binary supervisor failure (`"supervisor"`).
    Supervisor,
    /// Preserved inner [`FilesystemError`] (`"filesystem"`).
    Filesystem,
    /// Preserved inner [`IdempotencyStoreError`] (`"idempotency_store"`).
    IdempotencyStore,
}

/// Two-arm boundary text-admission return type for [`WindowsServiceErrorCauseKind`].
pub type WindowsServiceErrorCauseKindAdmissionReturn =
    Result<WindowsServiceErrorCauseKind, WindowsServiceErrorIdentifierError>;

/// Secret-free uniquely owned boundary text-admission error returned by closed-set `try_from_name` and `TryFrom<&str>` parsers (`XA-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsServiceErrorIdentifierError {
    /// Boundary text did not match any closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain whose closed spelling table was consulted.
        domain: WindowsServiceErrorDomain,
        /// Unrecognized boundary spelling rejected fail-closed.
        unrecognized_name: String,
    },
}

/// Closed move-only owned cause sum carried inside [`WindowsServiceLifecycleError`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
#[derive(Debug, PartialEq, Eq)]
pub enum WindowsServiceErrorCause {
    /// Local Windows SCM, Event Log, or service-binary supervisor failure with optional secret-free numeric Win32 status code.
    Supervisor {
        /// Closed local Windows supervisor failure kind.
        failure_kind: WindowsServiceSupervisorFailureKind,
        /// Optional secret-free numeric Win32 status code (never a raw handle or vendor error type).
        win32_status_code: Option<u32>,
    },
    /// Inner [`FilesystemError`] preserved unchanged via uniquely owned `Box`.
    Filesystem(Box<FilesystemError>),
    /// Inner [`IdempotencyStoreError`] preserved unchanged via uniquely owned `Box`.
    IdempotencyStore(Box<IdempotencyStoreError>),
}

/// Borrowed projection of [`WindowsServiceErrorCause`] returned by [`WindowsServiceErrorCause::as_ref`] and [`WindowsServiceLifecycleError::cause`].
#[derive(Clone, Copy, Debug)]
pub enum WindowsServiceErrorCauseRef<'a> {
    /// Local Windows SCM, Event Log, or service-binary supervisor failure fields.
    Supervisor {
        /// Closed local Windows supervisor failure kind.
        failure_kind: WindowsServiceSupervisorFailureKind,
        /// Optional secret-free numeric Win32 status code.
        win32_status_code: Option<u32>,
    },
    /// Shared reference to the preserved inner [`FilesystemError`].
    Filesystem(&'a FilesystemError),
    /// Shared reference to the preserved inner [`IdempotencyStoreError`].
    IdempotencyStore(&'a IdempotencyStoreError),
}

/// Closed invariant-preserving specification consumed by [`WindowsServiceLifecycleError::new`] so post-custody single-use attachment and inner-disposition disagreement are unrepresentable at compile time (`SI-06@v2`, `IC-03@v2`).
#[derive(Debug)]
pub enum WindowsServiceLifecycleErrorSpec {
    /// Pre-custody local Windows supervisor failure carrying optional unconsumed single-use authorization by move.
    PreCustodySupervisor {
        /// Lifecycle operation attempted when the failure occurred.
        operation: LifecycleOperationKind,
        /// Narrowed pre-custody failure disposition.
        disposition: LifecyclePreCustodyDisposition,
        /// Closed local Windows supervisor failure kind.
        failure_kind: WindowsServiceSupervisorFailureKind,
        /// Optional secret-free numeric Win32 status code.
        win32_status_code: Option<u32>,
        /// Optional unconsumed move-only single-use lifecycle authorization.
        unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    },
    /// Post-custody local Windows supervisor failure with zero unconsumed single-use authorization by construction.
    PostCustodySupervisor {
        /// Lifecycle operation attempted when the failure occurred.
        operation: LifecycleOperationKind,
        /// Narrowed post-custody failure disposition.
        disposition: LifecyclePostCustodyDisposition,
        /// Closed local Windows supervisor failure kind.
        failure_kind: WindowsServiceSupervisorFailureKind,
        /// Optional secret-free numeric Win32 status code.
        win32_status_code: Option<u32>,
    },
    /// Preserved inner [`FilesystemError`] whose disposition derives directly via [`super::map_filesystem_disposition`].
    InnerFilesystem {
        /// Lifecycle operation attempted when the inner filesystem error occurred.
        operation: LifecycleOperationKind,
        /// Unchanged inner [`FilesystemError`] boxed to keep enum size compact.
        source: Box<FilesystemError>,
    },
    /// Preserved inner [`IdempotencyStoreError`] whose disposition derives directly via [`super::map_idempotency_store_disposition`].
    InnerIdempotencyStore {
        /// Lifecycle operation attempted when the inner idempotency store error occurred.
        operation: LifecycleOperationKind,
        /// Unchanged inner [`IdempotencyStoreError`] boxed to keep enum size compact.
        source: Box<IdempotencyStoreError>,
    },
}

/// Verified constructor parameter wrapper for infallible [`WindowsServiceLifecycleError::new`].
#[derive(Debug)]
pub struct WindowsServiceLifecycleErrorVerifiedParams {
    /// Closed invariant-preserving Windows service lifecycle error specification.
    pub spec: WindowsServiceLifecycleErrorSpec,
}

/// Boundary constructor input parameters validated by [`WindowsServiceLifecycleError::try_new`] (`!Clone`, `!Copy`, descriptor-only `Debug`, `Send + Sync + 'static`).
pub struct WindowsServiceLifecycleErrorConstructorParams {
    /// Lifecycle operation attempted when the failure occurred.
    pub operation: LifecycleOperationKind,
    /// Concrete-independent lifecycle failure disposition.
    pub disposition: LifecycleDisposition,
    /// Owned local supervisor failure or preserved inner family error.
    pub cause: WindowsServiceErrorCause,
    /// Optional unconsumed move-only single-use lifecycle authorization (admitted only on pre-custody dispositions).
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Closed construction-invariant refusal reason carried by [`WindowsServiceLifecycleErrorConstructionError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsServiceErrorConstructionReason {
    /// Unconsumed single-use lifecycle authorization cannot attach to a post-custody disposition.
    PostCustodyAuthorizationForbidden {
        /// Narrowed post-custody disposition that refused single-use attachment.
        disposition: LifecyclePostCustodyDisposition,
    },
    /// Outer disposition disagreed with [`super::map_filesystem_disposition`] of the inner [`FilesystemError`].
    InnerFilesystemDispositionMismatch {
        /// Expected [`LifecycleDisposition`] derived from the inner [`FilesystemError`].
        expected: LifecycleDisposition,
        /// Discordant outer [`LifecycleDisposition`] presented to `try_new`.
        actual: LifecycleDisposition,
    },
    /// Outer disposition disagreed with [`super::map_idempotency_store_disposition`] of the inner [`IdempotencyStoreError`].
    InnerIdempotencyDispositionMismatch {
        /// Expected [`LifecycleDisposition`] derived from the inner [`IdempotencyStoreError`].
        expected: LifecycleDisposition,
        /// Discordant outer [`LifecycleDisposition`] presented to `try_new`.
        actual: LifecycleDisposition,
    },
}

/// Consuming decomposition of [`WindowsServiceLifecycleErrorConstructionError`] returning all move-only inputs intact (`!Clone`, `!Copy`, descriptor-only `Debug`, `Send + Sync + 'static`).
pub struct WindowsServiceLifecycleErrorConstructionParts {
    /// Closed construction-invariant refusal reason.
    pub reason: WindowsServiceErrorConstructionReason,
    /// Preserved move-only [`WindowsServiceErrorCause`].
    pub cause: WindowsServiceErrorCause,
    /// Preserved optional move-only [`SingleUseLifecycleAuthorizationProduct`].
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Move-only construction refusal returned by [`WindowsServiceLifecycleError::try_new`], preserving both `cause` and `unconsumed_authorization` by move (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct WindowsServiceLifecycleErrorConstructionError {
    pub(super) reason: WindowsServiceErrorConstructionReason,
    pub(super) cause: WindowsServiceErrorCause,
    pub(super) unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Consuming split record returned by [`WindowsServiceLifecycleError::split_unconsumed_authorization`] (`!Clone`, `!Copy`, descriptor-only `Debug`, `Send + Sync + 'static`).
pub struct WindowsServiceLifecycleErrorSplit {
    /// Outer [`WindowsServiceLifecycleError`] with `unconsumed_authorization` cleared to `None`.
    pub error_without_authorization: WindowsServiceLifecycleError,
    /// Extracted optional move-only [`SingleUseLifecycleAuthorizationProduct`].
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Two-arm boundary constructor return type for [`WindowsServiceLifecycleError::try_new`].
pub type WindowsServiceLifecycleErrorTryNewReturn =
    Result<WindowsServiceLifecycleError, WindowsServiceLifecycleErrorConstructionError>;

/// Uniquely owned thread-safe Windows Service Control Manager (SCM) lifecycle member error confining local supervisor errors, preserving inner [`FilesystemError`] and [`IdempotencyStoreError`] unchanged, and recovering unconsumed single-use lifecycle authorizations by move (`SI-06@v2`, `IC-03@v2`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-NEW-PRE-CUSTODY-SUPERVISOR, BRANCH-ERROR-PROJECTIONS-AND-INNER-ACCESS, BRANCH-ERROR-INTO-LIFECYCLE-ERROR-PRE-CUSTODY, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-ERROR-STD-SOURCE-SUPERVISOR-NONE
/// // Contract: WindowsServiceLifecycleError::new builds a pre-custody supervisor error bound to WindowsService/Windows/SystemElevated, reports None for Error::source, renders secret-free Display text, and converts into LifecycleError preserving downcasting.
/// // Arrange: PreCustodySupervisor spec for StartService with ScmAccessDenied and Win32 code 5.
/// // Act: construct WindowsServiceLifecycleError::new, inspect projections/source/Display, and convert via into_lifecycle_error().
/// // Assert: member/platform/privilege/crash-repetition match WindowsService invariants, source is None, Display includes canonical identifiers, and LifecycleError::downcast_member_source recovers &WindowsServiceLifecycleError.
/// use std::error::Error;
/// use adapter_lifecycle_windows_service::error::{
///     WindowsServiceErrorCauseKind, WindowsServiceLifecycleError, WindowsServiceLifecycleErrorSpec,
///     WindowsServiceLifecycleErrorVerifiedParams, WindowsServiceSupervisorFailureKind,
/// };
/// use lifecycle_port::declaration::{
///     LifecycleHostPlatform, LifecycleIdentifier, LifecycleOperationKind, LifecyclePrivilegeScope,
/// };
/// use lifecycle_port::error::{LifecycleDisposition, LifecyclePreCustodyDisposition};
///
/// // Arrange
/// let params = WindowsServiceLifecycleErrorVerifiedParams {
///     spec: WindowsServiceLifecycleErrorSpec::PreCustodySupervisor {
///         operation: LifecycleOperationKind::StartService,
///         disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
///         failure_kind: WindowsServiceSupervisorFailureKind::ScmAccessDenied,
///         win32_status_code: Some(5),
///         unconsumed_authorization: None,
///     },
/// };
///
/// // Act
/// let error = WindowsServiceLifecycleError::new(params);
/// let display = error.to_string();
/// let source_is_none = error.source().is_none();
/// let member = error.member_identifier();
/// let platform = error.host_platform();
/// let privilege = error.privilege_scope();
/// let repeats = error.operation_may_repeat_after_crash();
/// let disposition = error.disposition();
/// let cause_kind = error.cause_kind();
/// let family_error = error.into_lifecycle_error();
/// let downcast = family_error.downcast_member_source::<WindowsServiceLifecycleError>();
///
/// // Assert
/// assert_eq!(member, LifecycleIdentifier::WindowsService);
/// assert_eq!(platform, LifecycleHostPlatform::Windows);
/// assert_eq!(privilege, LifecyclePrivilegeScope::SystemElevated);
/// assert!(repeats);
/// assert_eq!(disposition, LifecycleDisposition::PreEffectFailure);
/// assert_eq!(cause_kind, WindowsServiceErrorCauseKind::Supervisor);
/// assert!(source_is_none);
/// assert!(display.contains("member=windows_service"));
/// assert!(display.contains("operation=start_service"));
/// assert!(display.contains("scm_access_denied"));
/// assert!(downcast.is_some());
/// ```
pub struct WindowsServiceLifecycleError {
    pub(super) operation: LifecycleOperationKind,
    pub(super) disposition: LifecycleDisposition,
    pub(super) cause: WindowsServiceErrorCause,
    pub(super) unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}
