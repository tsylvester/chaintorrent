//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::SystemdLifecycleSettingsError`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface::SystemdLifecycleSettingsError;

impl Display for SystemdLifecycleSettingsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySettingsDocument => {
                f.write_str("systemd lifecycle settings document is empty")
            }
            Self::SettingsDocumentExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "systemd lifecycle settings document length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::MalformedJsonDocument => {
                f.write_str("systemd lifecycle settings document is malformed JSON")
            }
            Self::RootMustBeJsonObject => {
                f.write_str("systemd lifecycle settings root must be a JSON object")
            }
            Self::UnknownIdentifierName { domain } => {
                write!(f, "unknown identifier name in domain {}", domain.name())
            }
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unknown wire code {wire_code} in domain {}",
                domain.name()
            ),
            Self::MissingRequiredField { field } => {
                write!(f, "missing required setting field {}", field.name())
            }
            Self::InvalidFieldType { field, expected } => write!(
                f,
                "invalid JSON value kind for field {}; expected {}",
                field.name(),
                expected.name()
            ),
            Self::IntegerOutOfTypeRange { field } => {
                write!(
                    f,
                    "integer value out of type range for field {}",
                    field.name()
                )
            }
            Self::DuplicateListEntry { field } => {
                write!(f, "duplicate list entry in field {}", field.name())
            }
            Self::UnitNamespaceExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "unit_namespace length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::InvalidPosixRootPath { field } => {
                write!(
                    f,
                    "invalid canonical POSIX root path for field {}",
                    field.name()
                )
            }
            Self::CoincidentRootPaths => {
                f.write_str("lock_root_dir and unit_file_root_dir must not coincide")
            }
            Self::EmptyAllowedSet { field } => {
                write!(
                    f,
                    "allowed scope set must not be empty for field {}",
                    field.name()
                )
            }
            Self::LockLeaseTtlOutOfRange {
                millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "lock_lease_ttl_millis {millis} outside {min_millis}..={max_millis}"
            ),
            Self::SupervisorDeadlineOutOfRange {
                millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "supervisor_deadline_millis {millis} outside {min_millis}..={max_millis}"
            ),
            Self::ShutdownGraceOutOfRange {
                millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "systemctl_shutdown_grace_millis {millis} outside {min_millis}..={max_millis}"
            ),
            Self::ShutdownGraceExceedsSupervisorDeadline {
                grace_millis,
                deadline_millis,
            } => write!(
                f,
                "systemctl_shutdown_grace_millis {grace_millis} exceeds supervisor_deadline_millis {deadline_millis}"
            ),
            Self::RetryAttemptsOutOfRange {
                attempts,
                max_attempts,
            } => write!(
                f,
                "max_retry_attempts {attempts} exceeds maximum {max_attempts}"
            ),
            Self::UnexpectedRetryBackoffWithoutRetries => {
                f.write_str("retry backoff configured while max_retry_attempts is 0")
            }
            Self::MissingRetryBackoffForRetries { field } => write!(
                f,
                "missing retry backoff field {} while retries are enabled",
                field.name()
            ),
            Self::RetryBaseBackoffOutOfRange {
                millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "retry_base_backoff_millis {millis} outside {min_millis}..={max_millis}"
            ),
            Self::RetryMaxBackoffOutOfRange {
                millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "retry_max_backoff_millis {millis} outside {min_millis}..={max_millis}"
            ),
            Self::RetryMaxBackoffPrecedesBase {
                base_millis,
                max_millis,
            } => write!(
                f,
                "retry_max_backoff_millis {max_millis} precedes retry_base_backoff_millis {base_millis}"
            ),
            Self::RetryMaxBackoffExceedsSupervisorDeadline {
                max_backoff_millis,
                deadline_millis,
            } => write!(
                f,
                "retry_max_backoff_millis {max_backoff_millis} exceeds supervisor_deadline_millis {deadline_millis}"
            ),
            Self::Declaration(err) => {
                write!(f, "lifecycle declaration admission failed: {err}")
            }
        }
    }
}

impl Error for SystemdLifecycleSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::EmptySettingsDocument
            | Self::SettingsDocumentExceedsMaximum { .. }
            | Self::MalformedJsonDocument
            | Self::RootMustBeJsonObject
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::MissingRequiredField { .. }
            | Self::InvalidFieldType { .. }
            | Self::IntegerOutOfTypeRange { .. }
            | Self::DuplicateListEntry { .. }
            | Self::UnitNamespaceExceedsMaximum { .. }
            | Self::InvalidPosixRootPath { .. }
            | Self::CoincidentRootPaths
            | Self::EmptyAllowedSet { .. }
            | Self::LockLeaseTtlOutOfRange { .. }
            | Self::SupervisorDeadlineOutOfRange { .. }
            | Self::ShutdownGraceOutOfRange { .. }
            | Self::ShutdownGraceExceedsSupervisorDeadline { .. }
            | Self::RetryAttemptsOutOfRange { .. }
            | Self::UnexpectedRetryBackoffWithoutRetries
            | Self::MissingRetryBackoffForRetries { .. }
            | Self::RetryBaseBackoffOutOfRange { .. }
            | Self::RetryMaxBackoffOutOfRange { .. }
            | Self::RetryMaxBackoffPrecedesBase { .. }
            | Self::RetryMaxBackoffExceedsSupervisorDeadline { .. } => None,
        }
    }
}
