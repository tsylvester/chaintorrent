//! Public closed identifiers, supervisor failure record, operation and error context, cause representations, constructor parameters, split output, construction refusal, and `SystemdLifecycleError` types for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use lifecycle_port::declaration::{
    LifecycleDeclarationError, LifecycleInspectionOperation, LifecycleLockScope,
    LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope, LifecycleSagaCompletionOperation,
    LifecycleUnitName, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

/// Closed identifier naming every text-admitted identifier domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SystemdLifecycleErrorDomain {
    /// [`SystemdLifecycleErrorDomain`] itself (`"domain"`).
    Domain,
    /// [`SystemdLifecycleCauseKind`] (`"cause_kind"`).
    CauseKind,
    /// [`SystemdSupervisorFailureKind`] (`"supervisor_failure_kind"`).
    SupervisorFailureKind,
    /// [`SystemdUnitDiagnosticState`] (`"unit_diagnostic_state"`).
    UnitDiagnosticState,
}

/// Two-arm boundary text-admission return type for [`SystemdLifecycleErrorDomain`].
pub type SystemdLifecycleErrorDomainAdmissionReturn =
    Result<SystemdLifecycleErrorDomain, SystemdLifecycleErrorIdentifierError>;

/// Closed cause-classification identifier classifying [`SystemdLifecycleErrorCause`] arms without `Debug` parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SystemdLifecycleCauseKind {
    /// Confined Linux `systemd`, `systemctl`, `journald`, or single-instance lock failure (`"supervisor"`).
    Supervisor,
    /// Preserved inner [`FilesystemError`] from `filesystem-port` (`"filesystem"`).
    Filesystem,
    /// Preserved inner [`IdempotencyStoreError`] from `idempotency-store-port` (`"idempotency_store"`).
    IdempotencyStore,
    /// Preserved inner [`LifecycleDeclarationError`] from `lifecycle-port` (`"declaration"`).
    Declaration,
}

/// Two-arm boundary text-admission return type for [`SystemdLifecycleCauseKind`].
pub type SystemdLifecycleCauseKindAdmissionReturn =
    Result<SystemdLifecycleCauseKind, SystemdLifecycleErrorIdentifierError>;

/// Closed vendor-free failure classification confining Linux `systemd`, `systemctl`, `journald`, and single-instance lock errors locally (`SI-06@v2`, `IC-03@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SystemdSupervisorFailureKind {
    /// Target Linux `systemd` unit does not exist (`"unit_not_found"`).
    UnitNotFound,
    /// Target Linux `systemd` unit already exists (`"unit_already_exists"`).
    UnitAlreadyExists,
    /// Linux `systemd` supervisor or `systemctl` boundary is unavailable (`"supervisor_unavailable"`).
    SupervisorUnavailable,
    /// Caller lacks privilege for the requested `systemd` scope (`"privilege_denied"`).
    PrivilegeDenied,
    /// Supervisor IPC or `systemctl` invocation exceeded its bounded deadline (`"operation_timed_out"`).
    OperationTimedOut,
    /// Another active instance holds the single-instance lock (`"single_instance_lock_held"`).
    SingleInstanceLockHeld,
    /// Linux `systemd` rejected the requested unit state transition (`"unit_state_transition_rejected"`).
    UnitStateTransitionRejected,
    /// `journald` diagnostic query could not be completed (`"journal_diagnostic_unavailable"`).
    JournalDiagnosticUnavailable,
}

/// Two-arm boundary text-admission return type for [`SystemdSupervisorFailureKind`].
pub type SystemdSupervisorFailureKindAdmissionReturn =
    Result<SystemdSupervisorFailureKind, SystemdLifecycleErrorIdentifierError>;

/// Closed diagnostic summary of observed Linux `systemd` unit state without leaking D-Bus or `systemctl` handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SystemdUnitDiagnosticState {
    /// Unit is active and running (`"active_running"`).
    ActiveRunning,
    /// Unit is inactive and dead (`"inactive_dead"`).
    InactiveDead,
    /// Unit is activating (`"activating"`).
    Activating,
    /// Unit is deactivating (`"deactivating"`).
    Deactivating,
    /// Unit entered a failed state (`"failed"`).
    Failed,
    /// Unit definition is not loaded by `systemd` (`"not_loaded"`).
    NotLoaded,
}

/// Two-arm boundary text-admission return type for [`SystemdUnitDiagnosticState`].
pub type SystemdUnitDiagnosticStateAdmissionReturn =
    Result<SystemdUnitDiagnosticState, SystemdLifecycleErrorIdentifierError>;

/// Secret-free uniquely owned boundary text-admission error returned by identifier `try_from_name` parsers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SystemdLifecycleErrorIdentifierError {
    /// Boundary text did not match any closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain whose closed spelling table was consulted.
        domain: SystemdLifecycleErrorDomain,
        /// Unrecognized boundary spelling that failed admission.
        unrecognized_name: String,
    },
}

/// Constructor parameters for [`SystemdSupervisorFailure::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemdSupervisorFailureParams {
    /// Closed Linux `systemd` supervisor failure classification.
    pub kind: SystemdSupervisorFailureKind,
    /// Optional observed Linux `systemd` unit diagnostic state.
    pub optional_unit_state: Option<SystemdUnitDiagnosticState>,
    /// Optional observed supervisor process exit code.
    pub optional_exit_code: Option<i32>,
}

/// Confined Linux `systemd` supervisor failure record holding zero OS handles or raw secret bytes (`SI-06@v2`, `IC-03@v2`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemdSupervisorFailure {
    pub(super) kind: SystemdSupervisorFailureKind,
    pub(super) optional_unit_state: Option<SystemdUnitDiagnosticState>,
    pub(super) optional_exit_code: Option<i32>,
}

/// Closed invariant-preserving operation context excluding `SagaRun` keys and unanchored fencing tokens by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SystemdLifecycleOperationContext {
    /// Read-only lock or service inspection with optional execution-stage idempotency key and zero fencing token.
    Inspection {
        /// Read-only inspection operation.
        operation: LifecycleInspectionOperation,
        /// Optional execution-stage idempotency key.
        optional_idempotency_key: Option<ExecutionStageIdempotencyKey>,
    },
    /// Primary mutating operation before idempotency-key binding (zero fencing token).
    UnkeyedMutation {
        /// Primary mutating lifecycle operation.
        operation: LifecyclePrimaryMutationOperation,
    },
    /// Keyed primary mutating operation carrying an execution-stage idempotency key and optional fencing token.
    KeyedMutation {
        /// Primary mutating lifecycle operation.
        operation: LifecyclePrimaryMutationOperation,
        /// Execution-stage idempotency key anchoring this mutation.
        idempotency_key: ExecutionStageIdempotencyKey,
        /// Optional lease fencing token anchoring this mutation.
        optional_fencing_token: Option<FencingToken>,
    },
    /// Saga finalizer or compensation operation carrying an execution-stage idempotency key and optional fencing token.
    SagaCompletion {
        /// Saga completion lifecycle operation.
        operation: LifecycleSagaCompletionOperation,
        /// Execution-stage idempotency key anchoring this saga completion.
        idempotency_key: ExecutionStageIdempotencyKey,
        /// Optional lease fencing token anchoring this saga completion.
        optional_fencing_token: Option<FencingToken>,
    },
}

/// Constructor parameters for [`SystemdLifecycleErrorContext::new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemdLifecycleErrorContextParams {
    /// Invariant-preserving operation context.
    pub operation_context: SystemdLifecycleOperationContext,
    /// Optional Linux `systemd` privilege scope.
    pub optional_privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional single-instance lock scope.
    pub optional_lock_scope: Option<LifecycleLockScope>,
    /// Optional validated lifecycle unit name.
    pub optional_unit_name: Option<LifecycleUnitName>,
}

/// Validated non-secret Linux `systemd` adapter error context bound to `LifecycleIdentifier::Systemd` and `LifecycleHostPlatform::Linux`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemdLifecycleErrorContext {
    pub(super) operation_context: SystemdLifecycleOperationContext,
    pub(super) optional_privilege_scope: Option<LifecyclePrivilegeScope>,
    pub(super) optional_lock_scope: Option<LifecycleLockScope>,
    pub(super) optional_unit_name: Option<LifecycleUnitName>,
}

/// Move-only owned cause preserving inner `FilesystemError`, `IdempotencyStoreError`, and `LifecycleDeclarationError` unchanged alongside confined supervisor failures.
#[derive(Debug, PartialEq, Eq)]
pub enum SystemdLifecycleErrorCause {
    /// Confined Linux `systemd` supervisor failure.
    Supervisor(SystemdSupervisorFailure),
    /// Preserved inner `filesystem-port` error.
    Filesystem(Box<FilesystemError>),
    /// Preserved inner `idempotency-store-port` error.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Preserved inner `lifecycle-port` declaration error.
    Declaration(Box<LifecycleDeclarationError>),
}

/// Borrowed read-only view over [`SystemdLifecycleErrorCause`].
#[derive(Clone, Copy, Debug)]
pub enum SystemdLifecycleErrorCauseRef<'a> {
    /// Borrowed confined Linux `systemd` supervisor failure.
    Supervisor(&'a SystemdSupervisorFailure),
    /// Borrowed preserved inner [`FilesystemError`].
    Filesystem(&'a FilesystemError),
    /// Borrowed preserved inner [`IdempotencyStoreError`].
    IdempotencyStore(&'a IdempotencyStoreError),
    /// Borrowed preserved inner [`LifecycleDeclarationError`].
    Declaration(&'a LifecycleDeclarationError),
}

/// Closed compile-time-verified specification partitioning pre-custody and post-custody construction for [`SystemdLifecycleError::new`].
#[derive(Debug)]
pub enum SystemdLifecycleErrorSpec {
    /// Pre-custody failure admitting optional move-only single-use authorization recovery.
    PreCustody {
        /// Pre-custody lifecycle failure disposition.
        disposition: LifecyclePreCustodyDisposition,
        /// Non-secret adapter error context.
        context: SystemdLifecycleErrorContext,
        /// Owned member error cause.
        cause: SystemdLifecycleErrorCause,
        /// Optional unconsumed single-use lifecycle authorization returned by move.
        unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    },
    /// Post-custody failure forbidding single-use authorization attachment by construction.
    PostCustody {
        /// Post-custody lifecycle failure disposition.
        disposition: LifecyclePostCustodyDisposition,
        /// Non-secret adapter error context.
        context: SystemdLifecycleErrorContext,
        /// Owned member error cause.
        cause: SystemdLifecycleErrorCause,
    },
}

/// Verified constructor parameter wrapper for infallible [`SystemdLifecycleError::new`].
#[derive(Debug)]
pub struct SystemdLifecycleErrorVerifiedParams {
    /// Compile-time-verified pre-custody or post-custody error specification.
    pub spec: SystemdLifecycleErrorSpec,
}

/// Unvalidated boundary constructor parameters for [`SystemdLifecycleError::try_new`].
pub struct SystemdLifecycleErrorConstructorParams {
    /// Lifecycle failure disposition.
    pub disposition: LifecycleDisposition,
    /// Non-secret adapter error context.
    pub context: SystemdLifecycleErrorContext,
    /// Owned member error cause.
    pub cause: SystemdLifecycleErrorCause,
    /// Optional unconsumed single-use lifecycle authorization.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Move-only output of [`SystemdLifecycleError::split_unconsumed_authorization`].
pub struct SystemdLifecycleErrorSplit {
    /// Retained [`SystemdLifecycleError`] with `unconsumed_authorization` cleared to `None`.
    pub error_without_authorization: SystemdLifecycleError,
    /// Extracted unconsumed [`SingleUseLifecycleAuthorizationProduct`] moved out intact.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Move-only boundary construction refusal returned by [`SystemdLifecycleError::try_new`] when a post-custody disposition carries an unconsumed single-use authorization.
pub struct SystemdLifecycleErrorConstructionError {
    pub(super) disposition: LifecyclePostCustodyDisposition,
    pub(super) unconsumed_authorization: SingleUseLifecycleAuthorizationProduct,
}

/// Uniquely owned thread-safe Linux `systemd` lifecycle member error carrying confined supervisor or preserved inner family errors and pre-custody single-use authorization recovery by move (`SI-06@v2`, `IC-03@v2`, `XA-04`).
pub struct SystemdLifecycleError {
    pub(super) disposition: LifecycleDisposition,
    pub(super) context: SystemdLifecycleErrorContext,
    pub(super) cause: SystemdLifecycleErrorCause,
    pub(super) unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Two-arm boundary construction return type for [`SystemdLifecycleError::try_new`].
pub type SystemdLifecycleErrorTryNewReturn =
    Result<SystemdLifecycleError, SystemdLifecycleErrorConstructionError>;
