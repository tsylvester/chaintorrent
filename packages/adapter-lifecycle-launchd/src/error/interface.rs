//! Public constants, closed failure identifiers, local failure details, custody context, construction refusal types, and [`LaunchdLifecycleError`] for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use lifecycle_port::declaration::{
    LifecycleIdentifier, LifecycleLockScope, LifecycleOperationKind, LifecyclePrivilegeScope,
    LifecycleUnitName, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LIFECYCLE_CAPABILITY_NAME, LifecycleDisposition, LifecyclePostCustodyDisposition,
    LifecyclePreCustodyDisposition,
};

/// Canonical capability identifier emitted by [`LaunchdLifecycleError::capability_name`] and `Display` (`"lifecycle"`).
pub const LAUNCHD_ERROR_CAPABILITY_NAME: &str = LIFECYCLE_CAPABILITY_NAME;

/// Canonical lifecycle member identifier owned by this macOS `launchd` adapter (`LifecycleIdentifier::Launchd`).
pub const LAUNCHD_ADAPTER_IDENTIFIER: LifecycleIdentifier = LifecycleIdentifier::Launchd;

/// Maximum byte length of non-secret OS supervisor diagnostic summaries attached to [`LaunchdLocalFailureDetail`] (`256`).
pub const MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES: usize = 256;

/// Closed failure-kind identifier classifying every local macOS `launchd` failure and preserved inner family error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LaunchdFailureKind {
    /// Property-list (plist) encoding or decoding failure (`"plist_serialization"`).
    PlistSerialization,
    /// `launchctl` supervisor invocation or exit failure (`"supervisor_invocation"`).
    SupervisorInvocation,
    /// OS permission refusal during `launchd` operation (`"permission_denied"`).
    PermissionDenied,
    /// Target `launchd` job or domain unit was not found (`"unit_not_found"`).
    UnitNotFound,
    /// Single-instance lock or lease contention (`"lock_contention"`).
    LockContention,
    /// `launchctl` supervisor call exceeded its bounded deadline (`"supervisor_timeout"`).
    SupervisorTimeout,
    /// Preserved inner `filesystem-port` failure (`"filesystem_inner"`).
    FilesystemInner,
    /// Preserved inner `idempotency-store-port` failure (`"idempotency_store_inner"`).
    IdempotencyStoreInner,
}

/// Narrowed closed subset of local macOS `launchd` failure kinds excluding preserved inner family errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LaunchdLocalFailureKind {
    /// Property-list (plist) encoding or decoding failure (`"plist_serialization"`).
    PlistSerialization,
    /// `launchctl` supervisor invocation or exit failure (`"supervisor_invocation"`).
    SupervisorInvocation,
    /// OS permission refusal during `launchd` operation (`"permission_denied"`).
    PermissionDenied,
    /// Target `launchd` job or domain unit was not found (`"unit_not_found"`).
    UnitNotFound,
    /// Single-instance lock or lease contention (`"lock_contention"`).
    LockContention,
    /// `launchctl` supervisor call exceeded its bounded deadline (`"supervisor_timeout"`).
    SupervisorTimeout,
}

/// Closed supervisor execution phase classifying where a confined local `launchd` failure occurred.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LaunchdSupervisorPhase {
    /// Pre-flight validation or readiness inspection (`"pre_flight"`).
    PreFlight,
    /// Property-list (plist) staging phase (`"plist_staging"`).
    PlistStaging,
    /// Single-instance lock or lease custody phase (`"custody_lease"`).
    CustodyLease,
    /// `launchctl` domain control phase (`"domain_control"`).
    DomainControl,
}

/// Infallible constructor parameters for [`LaunchdLocalFailureDetail::new`] without a diagnostic summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchdLocalFailureNewParams {
    /// Narrowed closed local `launchd` failure kind.
    pub kind: LaunchdLocalFailureKind,
    /// Supervisor execution phase where the local failure occurred.
    pub phase: LaunchdSupervisorPhase,
    /// Optional numeric exit status reported by `launchctl`.
    pub exit_code: Option<i32>,
}

/// Fallible boundary constructor parameters for [`LaunchdLocalFailureDetail::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchdLocalFailureBoundaryParams {
    /// Narrowed closed local `launchd` failure kind.
    pub kind: LaunchdLocalFailureKind,
    /// Supervisor execution phase where the local failure occurred.
    pub phase: LaunchdSupervisorPhase,
    /// Optional numeric exit status reported by `launchctl`.
    pub exit_code: Option<i32>,
    /// Optional bounded non-secret OS diagnostic summary (`1..=256` bytes, zero ASCII control chars).
    pub diagnostic_summary: Option<String>,
}

/// Confined secret-free local macOS `launchd` failure record sealing private validated fields.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchdLocalFailureDetail {
    /// Narrowed closed local `launchd` failure kind.
    pub(super) kind: LaunchdLocalFailureKind,
    /// Supervisor execution phase where the local failure occurred.
    pub(super) phase: LaunchdSupervisorPhase,
    /// Optional numeric exit status reported by `launchctl`.
    pub(super) exit_code: Option<i32>,
    /// Optional bounded non-secret diagnostic summary.
    pub(super) diagnostic_summary: Option<String>,
}

/// Two-arm boundary construction return type for [`LaunchdLocalFailureDetail::try_new`].
pub type LaunchdLocalFailureDetailReturn =
    Result<LaunchdLocalFailureDetail, LaunchdErrorConstructionError>;

/// Closed inner-and-local cause sum preserving inner `FilesystemError` and `IdempotencyStoreError` unchanged (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug, PartialEq, Eq)]
pub enum LaunchdLifecycleErrorCause {
    /// Confined local macOS `launchd` property-list or `launchctl` supervisor failure.
    Local(LaunchdLocalFailureDetail),
    /// Preserved inner `filesystem-port` family error boxed via unique ownership.
    Filesystem(Box<FilesystemError>),
    /// Preserved inner `idempotency-store-port` family error boxed via unique ownership.
    IdempotencyStore(Box<IdempotencyStoreError>),
}

/// Constructor parameters for [`LaunchdErrorContext::new`] over already-validated identifiers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchdErrorContextParams {
    /// Closed lifecycle operation being executed.
    pub operation: LifecycleOperationKind,
    /// Validated lifecycle privilege scope.
    pub privilege_scope: LifecyclePrivilegeScope,
    /// Validated single-instance lock scope.
    pub lock_scope: LifecycleLockScope,
    /// Optional validated target unit name.
    pub unit_name: Option<LifecycleUnitName>,
    /// Optional monotonic lease fencing token.
    pub fencing_token: Option<FencingToken>,
}

/// Validated non-secret operation and custody context carried on every [`LaunchdLifecycleError`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchdErrorContext {
    /// Closed lifecycle operation being executed.
    pub(super) operation: LifecycleOperationKind,
    /// Validated lifecycle privilege scope.
    pub(super) privilege_scope: LifecyclePrivilegeScope,
    /// Validated single-instance lock scope.
    pub(super) lock_scope: LifecycleLockScope,
    /// Optional validated target unit name.
    pub(super) unit_name: Option<LifecycleUnitName>,
    /// Optional monotonic lease fencing token.
    pub(super) fencing_token: Option<FencingToken>,
}

/// Closed secret-free refusal reason returned inside [`LaunchdErrorConstructionError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LaunchdErrorConstructionReason {
    /// Refuses vacuous `Some("")` diagnostic summaries so `None` represents absence.
    EmptyDiagnosticSummary,
    /// Refuses diagnostic summaries exceeding [`MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES`].
    DiagnosticSummaryExceedsMaximum {
        /// Actual byte length presented.
        actual_bytes: usize,
        /// Maximum admitted byte length (`256`).
        max_bytes: usize,
    },
    /// Refuses diagnostic summaries containing any ASCII control character (`byte < 0x20 || byte == 0x7F`).
    DiagnosticSummaryContainsControlChars,
    /// Refuses attaching an unconsumed single-use authorization to a post-custody disposition.
    PostCustodyAuthorizationForbidden {
        /// Post-custody disposition rejecting unconsumed authorization attachment.
        disposition: LifecyclePostCustodyDisposition,
    },
}

/// Move-only construction refusal preserving any unconsumed [`SingleUseLifecycleAuthorizationProduct`] by move (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct LaunchdErrorConstructionError {
    /// Closed construction refusal reason.
    pub(super) reason: LaunchdErrorConstructionReason,
    /// Optional unconsumed single-use lifecycle authorization returned intact by move.
    pub(super) unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Closed invariant-preserving specification partitioning pre-custody and post-custody [`LaunchdLifecycleError`] construction (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum LaunchdLifecycleErrorSpec {
    /// Pre-custody failure admitting optional move-only single-use authorization recovery.
    PreCustody {
        /// Narrowed pre-custody failure disposition.
        disposition: LifecyclePreCustodyDisposition,
        /// Validated operation and custody context.
        context: LaunchdErrorContext,
        /// Confined local or preserved inner family cause.
        cause: LaunchdLifecycleErrorCause,
        /// Optional unconsumed single-use authorization returned by move.
        unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    },
    /// Post-custody failure omitting unconsumed single-use authorization by construction.
    PostCustody {
        /// Narrowed post-custody failure disposition.
        disposition: LifecyclePostCustodyDisposition,
        /// Validated operation and custody context.
        context: LaunchdErrorContext,
        /// Confined local or preserved inner family cause.
        cause: LaunchdLifecycleErrorCause,
    },
}

/// Infallible verified constructor parameters for [`LaunchdLifecycleError::new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug)]
pub struct LaunchdLifecycleErrorVerifiedParams {
    /// Closed invariant-preserving error specification.
    pub spec: LaunchdLifecycleErrorSpec,
}

/// Fallible boundary constructor parameters for [`LaunchdLifecycleError::try_new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct LaunchdLifecycleErrorConstructorParams {
    /// Concrete-independent lifecycle failure disposition.
    pub disposition: LifecycleDisposition,
    /// Validated operation and custody context.
    pub context: LaunchdErrorContext,
    /// Confined local or preserved inner family cause.
    pub cause: LaunchdLifecycleErrorCause,
    /// Optional unconsumed single-use lifecycle authorization.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Consuming by-value decomposition record returned by [`LaunchdLifecycleError::into_parts`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct LaunchdLifecycleErrorParts {
    /// Concrete-independent lifecycle failure disposition.
    pub disposition: LifecycleDisposition,
    /// Validated operation and custody context.
    pub context: LaunchdErrorContext,
    /// Confined local or preserved inner family cause.
    pub cause: LaunchdLifecycleErrorCause,
    /// Optional unconsumed single-use lifecycle authorization.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Inner-error lift input for [`LaunchdLifecycleError::try_from_filesystem_error`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct FromFilesystemErrorParams {
    /// Validated operation and custody context.
    pub context: LaunchdErrorContext,
    /// Preserved inner `filesystem-port` family error.
    pub error: FilesystemError,
    /// Optional unconsumed single-use lifecycle authorization.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Inner-error lift input for [`LaunchdLifecycleError::try_from_idempotency_store_error`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct FromIdempotencyStoreErrorParams {
    /// Validated operation and custody context.
    pub context: LaunchdErrorContext,
    /// Preserved inner `idempotency-store-port` family error.
    pub error: IdempotencyStoreError,
    /// Optional unconsumed single-use lifecycle authorization.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Uniquely owned thread-safe member error for `LifecycleIdentifier::Launchd` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
pub struct LaunchdLifecycleError {
    /// Concrete-independent lifecycle failure disposition.
    pub(super) disposition: LifecycleDisposition,
    /// Validated operation and custody context.
    pub(super) context: LaunchdErrorContext,
    /// Confined local or preserved inner family cause.
    pub(super) cause: LaunchdLifecycleErrorCause,
    /// Optional unconsumed single-use lifecycle authorization (present only on pre-custody dispositions).
    pub(super) unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Two-arm fallible construction return type for [`LaunchdLifecycleError::try_new`], [`LaunchdLifecycleError::try_from_filesystem_error`], and [`LaunchdLifecycleError::try_from_idempotency_store_error`].
pub type LaunchdLifecycleErrorTryNewReturn =
    Result<LaunchdLifecycleError, LaunchdErrorConstructionError>;
