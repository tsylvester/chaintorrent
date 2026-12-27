//! Closed-set `ALL`, `name`, `try_from_name`, `TryFrom<&str>`, `Display`, and [`ScheduledTaskErrorIdentifierError`] implementations for [`super`].

use std::fmt::{Display, Formatter};

use super::interface::{
    ScheduledTaskErrorDomain, ScheduledTaskErrorDomainAdmissionReturn,
    ScheduledTaskErrorIdentifierError, ScheduledTaskFailureSourceKind,
    ScheduledTaskFailureSourceKindAdmissionReturn, ScheduledTaskInnerPortKind,
    ScheduledTaskInnerPortKindAdmissionReturn, ScheduledTaskSupervisorFailureKind,
    ScheduledTaskSupervisorFailureKindAdmissionReturn,
};

impl ScheduledTaskErrorDomain {
    /// Every closed [`ScheduledTaskErrorDomain`] variant in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::SupervisorFailureKind,
        Self::FailureSourceKind,
        Self::InnerPortKind,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this error domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SupervisorFailureKind => "supervisor_failure_kind",
            Self::FailureSourceKind => "failure_source_kind",
            Self::InnerPortKind => "inner_port_kind",
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`ScheduledTaskErrorDomain`], failing closed on any unrecognized string.
    pub fn try_from_name(name: &str) -> ScheduledTaskErrorDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ScheduledTaskErrorIdentifierError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for ScheduledTaskErrorDomain {
    type Error = ScheduledTaskErrorIdentifierError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl Display for ScheduledTaskErrorDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl ScheduledTaskSupervisorFailureKind {
    /// Every closed [`ScheduledTaskSupervisorFailureKind`] variant in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::TaskDefinitionRejected,
        Self::PrivilegeScopeDenied,
        Self::LockContention,
        Self::TaskNotRegistered,
        Self::SupervisorUnavailable,
        Self::SupervisorDeadlineElapsed,
        Self::SupervisorProtocolFault,
        Self::PostEffectStateDivergence,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this local Windows Task Scheduler failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TaskDefinitionRejected => "task_definition_rejected",
            Self::PrivilegeScopeDenied => "privilege_scope_denied",
            Self::LockContention => "lock_contention",
            Self::TaskNotRegistered => "task_not_registered",
            Self::SupervisorUnavailable => "supervisor_unavailable",
            Self::SupervisorDeadlineElapsed => "supervisor_deadline_elapsed",
            Self::SupervisorProtocolFault => "supervisor_protocol_fault",
            Self::PostEffectStateDivergence => "post_effect_state_divergence",
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`ScheduledTaskSupervisorFailureKind`], failing closed on any unrecognized string.
    pub fn try_from_name(name: &str) -> ScheduledTaskSupervisorFailureKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ScheduledTaskErrorIdentifierError::UnknownIdentifierName {
            domain: ScheduledTaskErrorDomain::SupervisorFailureKind,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for ScheduledTaskSupervisorFailureKind {
    type Error = ScheduledTaskErrorIdentifierError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl Display for ScheduledTaskSupervisorFailureKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl ScheduledTaskFailureSourceKind {
    /// Every closed [`ScheduledTaskFailureSourceKind`] variant in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 3] = [Self::Supervisor, Self::Filesystem, Self::IdempotencyStore];

    /// Returns the distinct canonical lowercase snake-case spelling for this failure source kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Supervisor => "supervisor",
            Self::Filesystem => "filesystem",
            Self::IdempotencyStore => "idempotency_store",
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`ScheduledTaskFailureSourceKind`], failing closed on any unrecognized string.
    pub fn try_from_name(name: &str) -> ScheduledTaskFailureSourceKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ScheduledTaskErrorIdentifierError::UnknownIdentifierName {
            domain: ScheduledTaskErrorDomain::FailureSourceKind,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for ScheduledTaskFailureSourceKind {
    type Error = ScheduledTaskErrorIdentifierError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl Display for ScheduledTaskFailureSourceKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl ScheduledTaskInnerPortKind {
    /// Every closed [`ScheduledTaskInnerPortKind`] variant in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::Filesystem, Self::IdempotencyStore];

    /// Returns the distinct canonical lowercase snake-case spelling for this inner port kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::IdempotencyStore => "idempotency_store",
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`ScheduledTaskInnerPortKind`], failing closed on any unrecognized string.
    pub fn try_from_name(name: &str) -> ScheduledTaskInnerPortKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ScheduledTaskErrorIdentifierError::UnknownIdentifierName {
            domain: ScheduledTaskErrorDomain::InnerPortKind,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for ScheduledTaskInnerPortKind {
    type Error = ScheduledTaskErrorIdentifierError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl Display for ScheduledTaskInnerPortKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Display for ScheduledTaskErrorIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown scheduled_task error identifier in domain {}: {}",
                domain.name(),
                unrecognized_name
            ),
        }
    }
}

impl std::error::Error for ScheduledTaskErrorIdentifierError {}
