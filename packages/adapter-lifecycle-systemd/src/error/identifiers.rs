//! Closed identifier spelling/admission, disposition projections, supervisor failure record, and adapter error context implementations for [`super`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use filesystem_port::error::FilesystemDisposition;
use idempotency_store_port::error::IdempotencyStoreDisposition;
use lifecycle_port::declaration::{
    LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope, LifecycleOperationKind,
    LifecyclePrivilegeScope, LifecycleUnitName,
};
use lifecycle_port::error::LifecycleDisposition;

use crate::declaration::{SYSTEMD_DECLARATION_HOST_PLATFORM, SYSTEMD_DECLARATION_IDENTIFIER};

use super::interface::{
    SystemdLifecycleCauseKind, SystemdLifecycleCauseKindAdmissionReturn,
    SystemdLifecycleErrorContext, SystemdLifecycleErrorContextParams, SystemdLifecycleErrorDomain,
    SystemdLifecycleErrorDomainAdmissionReturn, SystemdLifecycleErrorIdentifierError,
    SystemdLifecycleOperationContext, SystemdSupervisorFailure, SystemdSupervisorFailureKind,
    SystemdSupervisorFailureKindAdmissionReturn, SystemdSupervisorFailureParams,
    SystemdUnitDiagnosticState, SystemdUnitDiagnosticStateAdmissionReturn,
};

impl SystemdLifecycleErrorDomain {
    /// All closed variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::CauseKind,
        Self::SupervisorFailureKind,
        Self::UnitDiagnosticState,
    ];

    /// Returns the canonical lowercase snake-case spelling of this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::CauseKind => "cause_kind",
            Self::SupervisorFailureKind => "supervisor_failure_kind",
            Self::UnitDiagnosticState => "unit_diagnostic_state",
        }
    }

    /// Admits a boundary spelling into [`SystemdLifecycleErrorDomain`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> SystemdLifecycleErrorDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(
            SystemdLifecycleErrorIdentifierError::UnknownIdentifierName {
                domain: Self::Domain,
                unrecognized_name: name.to_owned(),
            },
        )
    }
}

impl TryFrom<&str> for SystemdLifecycleErrorDomain {
    type Error = SystemdLifecycleErrorIdentifierError;

    fn try_from(value: &str) -> SystemdLifecycleErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for SystemdLifecycleErrorDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl SystemdLifecycleCauseKind {
    /// All closed variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Supervisor,
        Self::Filesystem,
        Self::IdempotencyStore,
        Self::Declaration,
    ];

    /// Returns the canonical lowercase snake-case spelling of this cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Supervisor => "supervisor",
            Self::Filesystem => "filesystem",
            Self::IdempotencyStore => "idempotency_store",
            Self::Declaration => "declaration",
        }
    }

    /// Admits a boundary spelling into [`SystemdLifecycleCauseKind`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> SystemdLifecycleCauseKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(
            SystemdLifecycleErrorIdentifierError::UnknownIdentifierName {
                domain: SystemdLifecycleErrorDomain::CauseKind,
                unrecognized_name: name.to_owned(),
            },
        )
    }
}

impl TryFrom<&str> for SystemdLifecycleCauseKind {
    type Error = SystemdLifecycleErrorIdentifierError;

    fn try_from(value: &str) -> SystemdLifecycleCauseKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for SystemdLifecycleCauseKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl SystemdSupervisorFailureKind {
    /// All closed variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::UnitNotFound,
        Self::UnitAlreadyExists,
        Self::SupervisorUnavailable,
        Self::PrivilegeDenied,
        Self::OperationTimedOut,
        Self::SingleInstanceLockHeld,
        Self::UnitStateTransitionRejected,
        Self::JournalDiagnosticUnavailable,
    ];

    /// Returns the canonical lowercase snake-case spelling of this supervisor failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnitNotFound => "unit_not_found",
            Self::UnitAlreadyExists => "unit_already_exists",
            Self::SupervisorUnavailable => "supervisor_unavailable",
            Self::PrivilegeDenied => "privilege_denied",
            Self::OperationTimedOut => "operation_timed_out",
            Self::SingleInstanceLockHeld => "single_instance_lock_held",
            Self::UnitStateTransitionRejected => "unit_state_transition_rejected",
            Self::JournalDiagnosticUnavailable => "journal_diagnostic_unavailable",
        }
    }

    /// Admits a boundary spelling into [`SystemdSupervisorFailureKind`], failing closed on unrecognized names.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-06@v2, IC-03@v2, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
    /// // Contract: SystemdSupervisorFailureKind::try_from_name admits canonical spellings and fails closed on unknown names.
    /// // Arrange: canonical spelling for SingleInstanceLockHeld and an unrecognized spelling.
    /// // Act: invoke try_from_name on both inputs.
    /// // Assert: canonical spelling returns Ok(SingleInstanceLockHeld) and unrecognized spelling returns Err(UnknownIdentifierName).
    /// use adapter_lifecycle_systemd::error::{
    ///     SystemdLifecycleErrorDomain, SystemdLifecycleErrorIdentifierError,
    ///     SystemdSupervisorFailureKind,
    /// };
    ///
    /// // Arrange
    /// let known = SystemdSupervisorFailureKind::SingleInstanceLockHeld.name();
    /// let unknown = "unknown_systemd_failure";
    ///
    /// // Act
    /// let admitted = SystemdSupervisorFailureKind::try_from_name(known);
    /// let refused = SystemdSupervisorFailureKind::try_from_name(unknown);
    ///
    /// // Assert
    /// assert_eq!(admitted, Ok(SystemdSupervisorFailureKind::SingleInstanceLockHeld));
    /// assert_eq!(
    ///     refused,
    ///     Err(SystemdLifecycleErrorIdentifierError::UnknownIdentifierName {
    ///         domain: SystemdLifecycleErrorDomain::SupervisorFailureKind,
    ///         unrecognized_name: unknown.to_owned(),
    ///     })
    /// );
    /// ```
    pub fn try_from_name(name: &str) -> SystemdSupervisorFailureKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(
            SystemdLifecycleErrorIdentifierError::UnknownIdentifierName {
                domain: SystemdLifecycleErrorDomain::SupervisorFailureKind,
                unrecognized_name: name.to_owned(),
            },
        )
    }
}

impl TryFrom<&str> for SystemdSupervisorFailureKind {
    type Error = SystemdLifecycleErrorIdentifierError;

    fn try_from(value: &str) -> SystemdSupervisorFailureKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for SystemdSupervisorFailureKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl SystemdUnitDiagnosticState {
    /// All closed variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::ActiveRunning,
        Self::InactiveDead,
        Self::Activating,
        Self::Deactivating,
        Self::Failed,
        Self::NotLoaded,
    ];

    /// Returns the canonical lowercase snake-case spelling of this diagnostic state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ActiveRunning => "active_running",
            Self::InactiveDead => "inactive_dead",
            Self::Activating => "activating",
            Self::Deactivating => "deactivating",
            Self::Failed => "failed",
            Self::NotLoaded => "not_loaded",
        }
    }

    /// Admits a boundary spelling into [`SystemdUnitDiagnosticState`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> SystemdUnitDiagnosticStateAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(
            SystemdLifecycleErrorIdentifierError::UnknownIdentifierName {
                domain: SystemdLifecycleErrorDomain::UnitDiagnosticState,
                unrecognized_name: name.to_owned(),
            },
        )
    }
}

impl TryFrom<&str> for SystemdUnitDiagnosticState {
    type Error = SystemdLifecycleErrorIdentifierError;

    fn try_from(value: &str) -> SystemdUnitDiagnosticStateAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for SystemdUnitDiagnosticState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Display for SystemdLifecycleErrorIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized systemd lifecycle error identifier in domain {}: {}",
                domain.name(),
                unrecognized_name
            ),
        }
    }
}

impl std::error::Error for SystemdLifecycleErrorIdentifierError {}

/// Projects a [`FilesystemDisposition`] one-to-one onto [`LifecycleDisposition`] without degrading or collapsing dispositions (`XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-MAP-FILESYSTEM-DISPOSITION
/// // Contract: map_filesystem_disposition preserves all four disposition variants one-to-one.
/// // Arrange: FilesystemDisposition::PreEffectFailure and FilesystemDisposition::AmbiguousInFlightFailure.
/// // Act: project both via map_filesystem_disposition.
/// // Assert: each maps to its identically named LifecycleDisposition counterpart.
/// use adapter_lifecycle_systemd::error::map_filesystem_disposition;
/// use filesystem_port::error::FilesystemDisposition;
/// use lifecycle_port::error::LifecycleDisposition;
///
/// // Arrange
/// let pre = FilesystemDisposition::PreEffectFailure;
/// let ambiguous = FilesystemDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let mapped_pre = map_filesystem_disposition(pre);
/// let mapped_ambiguous = map_filesystem_disposition(ambiguous);
///
/// // Assert
/// assert_eq!(mapped_pre, LifecycleDisposition::PreEffectFailure);
/// assert_eq!(mapped_ambiguous, LifecycleDisposition::AmbiguousInFlightFailure);
/// ```
#[must_use]
pub const fn map_filesystem_disposition(
    disposition: FilesystemDisposition,
) -> LifecycleDisposition {
    match disposition {
        FilesystemDisposition::ValueRefusal => LifecycleDisposition::ValueRefusal,
        FilesystemDisposition::PreEffectFailure => LifecycleDisposition::PreEffectFailure,
        FilesystemDisposition::SettledPostEffectFailure => {
            LifecycleDisposition::SettledPostEffectFailure
        }
        FilesystemDisposition::AmbiguousInFlightFailure => {
            LifecycleDisposition::AmbiguousInFlightFailure
        }
    }
}

/// Projects an [`IdempotencyStoreDisposition`] one-to-one onto [`LifecycleDisposition`] without degrading or collapsing dispositions (`XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-MAP-IDEMPOTENCY-STORE-DISPOSITION
/// // Contract: map_idempotency_store_disposition preserves all four disposition variants one-to-one.
/// // Arrange: IdempotencyStoreDisposition::ValueRefusal and IdempotencyStoreDisposition::SettledPostEffectFailure.
/// // Act: project both via map_idempotency_store_disposition.
/// // Assert: each maps to its identically named LifecycleDisposition counterpart.
/// use adapter_lifecycle_systemd::error::map_idempotency_store_disposition;
/// use idempotency_store_port::error::IdempotencyStoreDisposition;
/// use lifecycle_port::error::LifecycleDisposition;
///
/// // Arrange
/// let refusal = IdempotencyStoreDisposition::ValueRefusal;
/// let settled = IdempotencyStoreDisposition::SettledPostEffectFailure;
///
/// // Act
/// let mapped_refusal = map_idempotency_store_disposition(refusal);
/// let mapped_settled = map_idempotency_store_disposition(settled);
///
/// // Assert
/// assert_eq!(mapped_refusal, LifecycleDisposition::ValueRefusal);
/// assert_eq!(mapped_settled, LifecycleDisposition::SettledPostEffectFailure);
/// ```
#[must_use]
pub const fn map_idempotency_store_disposition(
    disposition: IdempotencyStoreDisposition,
) -> LifecycleDisposition {
    match disposition {
        IdempotencyStoreDisposition::ValueRefusal => LifecycleDisposition::ValueRefusal,
        IdempotencyStoreDisposition::PreEffectFailure => LifecycleDisposition::PreEffectFailure,
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            LifecycleDisposition::SettledPostEffectFailure
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            LifecycleDisposition::AmbiguousInFlightFailure
        }
    }
}

impl SystemdSupervisorFailure {
    /// Constructs a sealed confined [`SystemdSupervisorFailure`] infallibly (`SI-06@v2`, `IC-03@v2`, `XA-04`).
    #[must_use]
    pub const fn new(params: SystemdSupervisorFailureParams) -> Self {
        Self {
            kind: params.kind,
            optional_unit_state: params.optional_unit_state,
            optional_exit_code: params.optional_exit_code,
        }
    }

    /// Returns the closed supervisor failure kind.
    #[must_use]
    pub const fn kind(self) -> SystemdSupervisorFailureKind {
        self.kind
    }

    /// Returns the optional observed Linux `systemd` unit diagnostic state.
    #[must_use]
    pub const fn optional_unit_state(self) -> Option<SystemdUnitDiagnosticState> {
        self.optional_unit_state
    }

    /// Returns the optional observed supervisor process exit code.
    #[must_use]
    pub const fn optional_exit_code(self) -> Option<i32> {
        self.optional_exit_code
    }
}

impl Display for SystemdSupervisorFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "kind={}", self.kind.name())?;
        if let Some(unit_state) = self.optional_unit_state {
            write!(f, ", unit_state={}", unit_state.name())?;
        }
        if let Some(exit_code) = self.optional_exit_code {
            write!(f, ", exit_code={exit_code}")?;
        }
        Ok(())
    }
}

impl SystemdLifecycleErrorContext {
    /// Constructs a sealed [`SystemdLifecycleErrorContext`] infallibly.
    #[must_use]
    pub fn new(params: SystemdLifecycleErrorContextParams) -> Self {
        Self {
            operation_context: params.operation_context,
            optional_privilege_scope: params.optional_privilege_scope,
            optional_lock_scope: params.optional_lock_scope,
            optional_unit_name: params.optional_unit_name,
        }
    }

    /// Returns the fixed Linux `systemd` member identifier (`LifecycleIdentifier::Systemd`).
    #[must_use]
    pub const fn member_identifier(&self) -> LifecycleIdentifier {
        SYSTEMD_DECLARATION_IDENTIFIER
    }

    /// Returns the fixed Linux host platform (`LifecycleHostPlatform::Linux`).
    #[must_use]
    pub const fn host_platform(&self) -> LifecycleHostPlatform {
        SYSTEMD_DECLARATION_HOST_PLATFORM
    }

    /// Returns the widened [`LifecycleOperationKind`] for this error context.
    #[must_use]
    pub const fn operation(&self) -> LifecycleOperationKind {
        match self.operation_context {
            SystemdLifecycleOperationContext::Inspection { operation, .. } => {
                operation.into_operation_kind()
            }
            SystemdLifecycleOperationContext::UnkeyedMutation { operation }
            | SystemdLifecycleOperationContext::KeyedMutation { operation, .. } => {
                operation.into_operation_kind()
            }
            SystemdLifecycleOperationContext::SagaCompletion { operation, .. } => {
                operation.into_operation_kind()
            }
        }
    }

    /// Returns the sealed [`SystemdLifecycleOperationContext`].
    #[must_use]
    pub const fn operation_context(&self) -> SystemdLifecycleOperationContext {
        self.operation_context
    }

    /// Returns the optional privilege scope.
    #[must_use]
    pub const fn optional_privilege_scope(&self) -> Option<LifecyclePrivilegeScope> {
        self.optional_privilege_scope
    }

    /// Returns the optional single-instance lock scope.
    #[must_use]
    pub const fn optional_lock_scope(&self) -> Option<LifecycleLockScope> {
        self.optional_lock_scope
    }

    /// Borrows the optional validated lifecycle unit name.
    #[must_use]
    pub fn optional_unit_name(&self) -> Option<&LifecycleUnitName> {
        self.optional_unit_name.as_ref()
    }

    /// Returns the optional execution-stage idempotency key.
    #[must_use]
    pub const fn optional_idempotency_key(&self) -> Option<ExecutionStageIdempotencyKey> {
        match self.operation_context {
            SystemdLifecycleOperationContext::Inspection {
                optional_idempotency_key,
                ..
            } => optional_idempotency_key,
            SystemdLifecycleOperationContext::UnkeyedMutation { .. } => None,
            SystemdLifecycleOperationContext::KeyedMutation {
                idempotency_key, ..
            }
            | SystemdLifecycleOperationContext::SagaCompletion {
                idempotency_key, ..
            } => Some(idempotency_key),
        }
    }

    /// Returns the optional lease fencing token.
    #[must_use]
    pub const fn optional_fencing_token(&self) -> Option<FencingToken> {
        match self.operation_context {
            SystemdLifecycleOperationContext::Inspection { .. }
            | SystemdLifecycleOperationContext::UnkeyedMutation { .. } => None,
            SystemdLifecycleOperationContext::KeyedMutation {
                optional_fencing_token,
                ..
            }
            | SystemdLifecycleOperationContext::SagaCompletion {
                optional_fencing_token,
                ..
            } => optional_fencing_token,
        }
    }
}

impl Display for SystemdLifecycleErrorContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "member={}, platform={}, operation={}",
            self.member_identifier().name(),
            self.host_platform().name(),
            self.operation().name()
        )?;
        if let Some(privilege_scope) = self.optional_privilege_scope {
            write!(f, ", privilege_scope={}", privilege_scope.name())?;
        }
        if let Some(lock_scope) = self.optional_lock_scope {
            write!(f, ", lock_scope={}", lock_scope.name())?;
        }
        if let Some(unit_name) = &self.optional_unit_name {
            write!(f, ", unit={}", unit_name.as_str())?;
        }
        if let Some(key) = self.optional_idempotency_key() {
            write!(
                f,
                ", idempotency_scope={}",
                key.execution_scope_kind().name()
            )?;
        }
        if let Some(token) = self.optional_fencing_token() {
            write!(f, ", fencing_token={}", token.sequence())?;
        }
        Ok(())
    }
}
