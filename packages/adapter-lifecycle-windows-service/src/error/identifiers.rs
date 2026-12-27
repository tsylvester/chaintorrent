//! Closed identifier spellings, boundary text admission, `Display`, inner disposition mappers, and cause projections for [`super`].

use std::fmt::{Display, Formatter};

use filesystem_port::error::FilesystemDisposition;
use idempotency_store_port::error::IdempotencyStoreDisposition;
use lifecycle_port::error::LifecycleDisposition;

use super::interface::{
    WindowsServiceErrorCause, WindowsServiceErrorCauseKind,
    WindowsServiceErrorCauseKindAdmissionReturn, WindowsServiceErrorCauseRef,
    WindowsServiceErrorDomain, WindowsServiceErrorDomainAdmissionReturn,
    WindowsServiceErrorIdentifierError, WindowsServiceSupervisorFailureKind,
    WindowsServiceSupervisorFailureKindAdmissionReturn,
};

impl WindowsServiceErrorDomain {
    /// All closed [`WindowsServiceErrorDomain`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [Self::Domain, Self::SupervisorFailure, Self::CauseCategory];

    /// Returns the canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SupervisorFailure => "supervisor_failure",
            Self::CauseCategory => "cause_category",
        }
    }

    /// Admits boundary text into [`WindowsServiceErrorDomain`] or fails closed with [`WindowsServiceErrorIdentifierError`].
    pub fn try_from_name(name: &str) -> WindowsServiceErrorDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(WindowsServiceErrorIdentifierError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for WindowsServiceErrorDomain {
    type Error = WindowsServiceErrorIdentifierError;

    fn try_from(value: &str) -> WindowsServiceErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for WindowsServiceErrorDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl WindowsServiceSupervisorFailureKind {
    /// All closed [`WindowsServiceSupervisorFailureKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 11] = [
        Self::ScmAccessDenied,
        Self::ScmDatabaseLocked,
        Self::ServiceNotInstalled,
        Self::ServiceAlreadyExists,
        Self::ServiceMarkedForDeletion,
        Self::BinaryPathPolicyViolation,
        Self::SingleInstanceLockContention,
        Self::ControlDispatchTimedOut,
        Self::ServiceTransitionFailed,
        Self::EventLogUnavailable,
        Self::SupervisorProtocolFault,
    ];

    /// Returns the canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ScmAccessDenied => "scm_access_denied",
            Self::ScmDatabaseLocked => "scm_database_locked",
            Self::ServiceNotInstalled => "service_not_installed",
            Self::ServiceAlreadyExists => "service_already_exists",
            Self::ServiceMarkedForDeletion => "service_marked_for_deletion",
            Self::BinaryPathPolicyViolation => "binary_path_policy_violation",
            Self::SingleInstanceLockContention => "single_instance_lock_contention",
            Self::ControlDispatchTimedOut => "control_dispatch_timed_out",
            Self::ServiceTransitionFailed => "service_transition_failed",
            Self::EventLogUnavailable => "event_log_unavailable",
            Self::SupervisorProtocolFault => "supervisor_protocol_fault",
        }
    }

    /// Admits boundary text into [`WindowsServiceSupervisorFailureKind`] or fails closed with [`WindowsServiceErrorIdentifierError`].
    pub fn try_from_name(name: &str) -> WindowsServiceSupervisorFailureKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(WindowsServiceErrorIdentifierError::UnknownIdentifierName {
            domain: WindowsServiceErrorDomain::SupervisorFailure,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for WindowsServiceSupervisorFailureKind {
    type Error = WindowsServiceErrorIdentifierError;

    fn try_from(value: &str) -> WindowsServiceSupervisorFailureKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for WindowsServiceSupervisorFailureKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl WindowsServiceErrorCauseKind {
    /// All closed [`WindowsServiceErrorCauseKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [Self::Supervisor, Self::Filesystem, Self::IdempotencyStore];

    /// Returns the canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Supervisor => "supervisor",
            Self::Filesystem => "filesystem",
            Self::IdempotencyStore => "idempotency_store",
        }
    }

    /// Admits boundary text into [`WindowsServiceErrorCauseKind`] or fails closed with [`WindowsServiceErrorIdentifierError`].
    pub fn try_from_name(name: &str) -> WindowsServiceErrorCauseKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(WindowsServiceErrorIdentifierError::UnknownIdentifierName {
            domain: WindowsServiceErrorDomain::CauseCategory,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for WindowsServiceErrorCauseKind {
    type Error = WindowsServiceErrorIdentifierError;

    fn try_from(value: &str) -> WindowsServiceErrorCauseKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for WindowsServiceErrorCauseKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Display for WindowsServiceErrorIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier: {}",
                domain.name(),
                unrecognized_name
            ),
        }
    }
}

impl std::error::Error for WindowsServiceErrorIdentifierError {}

/// Maps [`FilesystemDisposition`] bijectively onto [`LifecycleDisposition`] preserving pre-custody vs post-custody classification (`SI-06@v2`, `IC-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-MAP-INNER-DISPOSITIONS
/// // Contract: map_filesystem_disposition maps every FilesystemDisposition variant bijectively onto its matching LifecycleDisposition variant.
/// // Arrange: ValueRefusal and AmbiguousInFlightFailure filesystem dispositions.
/// // Act: map both via map_filesystem_disposition.
/// // Assert: pre-custody maps to ValueRefusal and post-custody maps to AmbiguousInFlightFailure.
/// use adapter_lifecycle_windows_service::error::map_filesystem_disposition;
/// use filesystem_port::error::FilesystemDisposition;
/// use lifecycle_port::error::LifecycleDisposition;
///
/// // Arrange
/// let pre = FilesystemDisposition::ValueRefusal;
/// let post = FilesystemDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let mapped_pre = map_filesystem_disposition(pre);
/// let mapped_post = map_filesystem_disposition(post);
///
/// // Assert
/// assert_eq!(mapped_pre, LifecycleDisposition::ValueRefusal);
/// assert_eq!(mapped_post, LifecycleDisposition::AmbiguousInFlightFailure);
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

/// Maps [`IdempotencyStoreDisposition`] bijectively onto [`LifecycleDisposition`] preserving pre-custody vs post-custody classification (`SI-06@v2`, `IC-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-MAP-INNER-DISPOSITIONS
/// // Contract: map_idempotency_store_disposition maps every IdempotencyStoreDisposition variant bijectively onto its matching LifecycleDisposition variant.
/// // Arrange: PreEffectFailure and SettledPostEffectFailure idempotency-store dispositions.
/// // Act: map both via map_idempotency_store_disposition.
/// // Assert: pre-custody maps to PreEffectFailure and post-custody maps to SettledPostEffectFailure.
/// use adapter_lifecycle_windows_service::error::map_idempotency_store_disposition;
/// use idempotency_store_port::error::IdempotencyStoreDisposition;
/// use lifecycle_port::error::LifecycleDisposition;
///
/// // Arrange
/// let pre = IdempotencyStoreDisposition::PreEffectFailure;
/// let post = IdempotencyStoreDisposition::SettledPostEffectFailure;
///
/// // Act
/// let mapped_pre = map_idempotency_store_disposition(pre);
/// let mapped_post = map_idempotency_store_disposition(post);
///
/// // Assert
/// assert_eq!(mapped_pre, LifecycleDisposition::PreEffectFailure);
/// assert_eq!(mapped_post, LifecycleDisposition::SettledPostEffectFailure);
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

impl WindowsServiceErrorCause {
    /// Returns the closed [`WindowsServiceErrorCauseKind`] classifying this cause arm.
    #[must_use]
    pub const fn kind(&self) -> WindowsServiceErrorCauseKind {
        match self {
            Self::Supervisor { .. } => WindowsServiceErrorCauseKind::Supervisor,
            Self::Filesystem(_) => WindowsServiceErrorCauseKind::Filesystem,
            Self::IdempotencyStore(_) => WindowsServiceErrorCauseKind::IdempotencyStore,
        }
    }

    /// Borrows this cause as a copyable [`WindowsServiceErrorCauseRef`] without cloning inner family errors.
    #[must_use]
    pub fn as_ref(&self) -> WindowsServiceErrorCauseRef<'_> {
        match self {
            Self::Supervisor {
                failure_kind,
                win32_status_code,
            } => WindowsServiceErrorCauseRef::Supervisor {
                failure_kind: *failure_kind,
                win32_status_code: *win32_status_code,
            },
            Self::Filesystem(source) => WindowsServiceErrorCauseRef::Filesystem(source.as_ref()),
            Self::IdempotencyStore(source) => {
                WindowsServiceErrorCauseRef::IdempotencyStore(source.as_ref())
            }
        }
    }
}

impl WindowsServiceErrorCauseRef<'_> {
    /// Returns the closed [`WindowsServiceErrorCauseKind`] classifying this borrowed cause arm.
    #[must_use]
    pub const fn kind(&self) -> WindowsServiceErrorCauseKind {
        match self {
            Self::Supervisor { .. } => WindowsServiceErrorCauseKind::Supervisor,
            Self::Filesystem(_) => WindowsServiceErrorCauseKind::Filesystem,
            Self::IdempotencyStore(_) => WindowsServiceErrorCauseKind::IdempotencyStore,
        }
    }
}
