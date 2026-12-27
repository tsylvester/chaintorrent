//! Closed-set identifier methods (`ALL`, `name`, `try_from_name`, `wire_code`, `try_from_wire_code`) and `Display`/`Error` implementations for [`super`].

use std::error::Error;
use std::fmt;

use super::interface::{
    ScheduledTaskSettingsDomain, ScheduledTaskSettingsDomainAdmissionReturn,
    ScheduledTaskSettingsError, ScheduledTaskSettingsField,
    ScheduledTaskSettingsFieldAdmissionReturn, ScheduledTaskSettingsSchemaVersion,
    ScheduledTaskSettingsSchemaVersionAdmissionReturn,
};

impl ScheduledTaskSettingsDomain {
    /// All closed [`ScheduledTaskSettingsDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [Self::Domain, Self::SchemaVersion, Self::Field];

    /// Returns the canonical lowercase snake-case spelling for this closed domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SchemaVersion => "schema_version",
            Self::Field => "field",
        }
    }

    /// Admits a canonical lowercase snake-case domain spelling at the text boundary.
    pub fn try_from_name(name: &str) -> ScheduledTaskSettingsDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ScheduledTaskSettingsError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero wire code for this closed domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::SchemaVersion => 2_u8,
            Self::Field => 3_u8,
        }
    }

    /// Admits a nonzero `u8` wire code at the binary boundary.
    pub fn try_from_wire_code(wire_code: u8) -> ScheduledTaskSettingsDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(ScheduledTaskSettingsError::UnknownWireCode {
            domain: Self::Domain,
            wire_code,
        })
    }
}

impl TryFrom<&str> for ScheduledTaskSettingsDomain {
    type Error = ScheduledTaskSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ScheduledTaskSettingsDomain {
    type Error = ScheduledTaskSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl ScheduledTaskSettingsSchemaVersion {
    /// All closed [`ScheduledTaskSettingsSchemaVersion`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling for this schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits a canonical schema-version spelling at the text boundary.
    pub fn try_from_name(name: &str) -> ScheduledTaskSettingsSchemaVersionAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ScheduledTaskSettingsError::UnknownIdentifierName {
            domain: ScheduledTaskSettingsDomain::SchemaVersion,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero wire code for this schema version.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits a nonzero `u8` wire code at the binary boundary.
    pub fn try_from_wire_code(wire_code: u8) -> ScheduledTaskSettingsSchemaVersionAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(ScheduledTaskSettingsError::UnknownWireCode {
            domain: ScheduledTaskSettingsDomain::SchemaVersion,
            wire_code,
        })
    }
}

impl TryFrom<&str> for ScheduledTaskSettingsSchemaVersion {
    type Error = ScheduledTaskSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ScheduledTaskSettingsSchemaVersion {
    type Error = ScheduledTaskSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl ScheduledTaskSettingsField {
    /// All closed [`ScheduledTaskSettingsField`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 8] = [
        Self::SchemaVersion,
        Self::TaskName,
        Self::TaskFolderPrefix,
        Self::LockRoot,
        Self::SupervisorDeadlineMillis,
        Self::MaxRetryAttempts,
        Self::InitialRetryBackoffMillis,
        Self::MaxRetryBackoffMillis,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling for this field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::TaskName => "task_name",
            Self::TaskFolderPrefix => "task_folder_prefix",
            Self::LockRoot => "lock_root",
            Self::SupervisorDeadlineMillis => "supervisor_deadline_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::InitialRetryBackoffMillis => "initial_retry_backoff_millis",
            Self::MaxRetryBackoffMillis => "max_retry_backoff_millis",
        }
    }

    /// Admits a canonical JSON key spelling at the text boundary.
    pub fn try_from_name(name: &str) -> ScheduledTaskSettingsFieldAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ScheduledTaskSettingsError::UnknownIdentifierName {
            domain: ScheduledTaskSettingsDomain::Field,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero wire code for this field.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::TaskName => 2_u8,
            Self::TaskFolderPrefix => 3_u8,
            Self::LockRoot => 4_u8,
            Self::SupervisorDeadlineMillis => 5_u8,
            Self::MaxRetryAttempts => 6_u8,
            Self::InitialRetryBackoffMillis => 7_u8,
            Self::MaxRetryBackoffMillis => 8_u8,
        }
    }

    /// Admits a nonzero `u8` wire code at the binary boundary.
    pub fn try_from_wire_code(wire_code: u8) -> ScheduledTaskSettingsFieldAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(ScheduledTaskSettingsError::UnknownWireCode {
            domain: ScheduledTaskSettingsDomain::Field,
            wire_code,
        })
    }
}

impl TryFrom<&str> for ScheduledTaskSettingsField {
    type Error = ScheduledTaskSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ScheduledTaskSettingsField {
    type Error = ScheduledTaskSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl fmt::Display for ScheduledTaskSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentExceedsMaxDepth {
                actual_depth,
                max_depth,
            } => write!(
                f,
                "scheduled task settings JSON depth {actual_depth} exceeds maximum {max_depth}"
            ),
            Self::DocumentExceedsMaxNodes {
                actual_nodes,
                max_nodes,
            } => write!(
                f,
                "scheduled task settings JSON node count {actual_nodes} exceeds maximum {max_nodes}"
            ),
            Self::DocumentExceedsMaxBytes {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "scheduled task settings JSON byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::DocumentNotObject => {
                f.write_str("scheduled task settings JSON root must be an object")
            }
            Self::ObjectExceedsMaxKeys {
                actual_keys,
                max_keys,
            } => write!(
                f,
                "scheduled task settings JSON object key count {actual_keys} exceeds maximum {max_keys}"
            ),
            Self::UnknownField { field } => {
                write!(f, "unknown scheduled task settings field '{field}'")
            }
            Self::MissingRequiredField { field } => {
                write!(
                    f,
                    "missing required scheduled task settings field '{}'",
                    field.name()
                )
            }
            Self::InvalidFieldType { field } => {
                write!(
                    f,
                    "invalid JSON type for scheduled task settings field '{}'",
                    field.name()
                )
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier '{unrecognized_name}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unknown {} wire code {wire_code}", domain.name())
            }
            Self::InvalidTaskName(inner) => write!(f, "invalid scheduled task name: {inner}"),
            Self::InvalidTaskFolderPrefix { byte_length } => {
                write!(
                    f,
                    "invalid scheduled task folder prefix ({byte_length} bytes)"
                )
            }
            Self::InvalidLockRoot { byte_length } => {
                write!(f, "invalid scheduled task lock root ({byte_length} bytes)")
            }
            Self::SupervisorDeadlineOutOfBounds {
                supervisor_deadline_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "supervisor deadline {supervisor_deadline_millis}ms outside {min_millis}..={max_millis}ms"
            ),
            Self::RetryAttemptsOutOfBounds {
                max_retry_attempts,
                max_allowed,
            } => write!(
                f,
                "max retry attempts {max_retry_attempts} exceeds maximum {max_allowed}"
            ),
            Self::RetryBackoffOutOfBounds {
                field,
                backoff_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "{} {backoff_millis}ms outside {min_millis}..={max_millis}ms",
                field.name()
            ),
            Self::BackoffRangeInverted {
                initial_retry_backoff_millis,
                max_retry_backoff_millis,
            } => write!(
                f,
                "max retry backoff {max_retry_backoff_millis}ms is below initial backoff {initial_retry_backoff_millis}ms"
            ),
            Self::BackoffExceedsSupervisorDeadline {
                max_retry_backoff_millis,
                supervisor_deadline_millis,
            } => write!(
                f,
                "max retry backoff {max_retry_backoff_millis}ms exceeds supervisor deadline {supervisor_deadline_millis}ms"
            ),
        }
    }
}

impl Error for ScheduledTaskSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidTaskName(inner) => Some(inner),
            Self::DocumentExceedsMaxDepth { .. }
            | Self::DocumentExceedsMaxNodes { .. }
            | Self::DocumentExceedsMaxBytes { .. }
            | Self::DocumentNotObject
            | Self::ObjectExceedsMaxKeys { .. }
            | Self::UnknownField { .. }
            | Self::MissingRequiredField { .. }
            | Self::InvalidFieldType { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::InvalidTaskFolderPrefix { .. }
            | Self::InvalidLockRoot { .. }
            | Self::SupervisorDeadlineOutOfBounds { .. }
            | Self::RetryAttemptsOutOfBounds { .. }
            | Self::RetryBackoffOutOfBounds { .. }
            | Self::BackoffRangeInverted { .. }
            | Self::BackoffExceedsSupervisorDeadline { .. } => None,
        }
    }
}
