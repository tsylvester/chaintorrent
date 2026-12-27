//! Closed wire-coded identifier implementations, privilege-scope mappings, and secret-free `Display`/`Error` formatting for [`super`].

use std::error::Error;
use std::fmt;

use lifecycle_port::declaration::{LifecyclePrivilegeScope, LifecyclePrivilegeScopeAdmission};

use super::interface::{
    LaunchdDomainTarget, LaunchdRetryBackoffMode, LaunchdSettingField, LaunchdSettingsDomain,
    LaunchdSettingsError, LaunchdSettingsSchemaVersion,
};

impl LaunchdSettingsDomain {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::SchemaVersion,
        Self::DomainTarget,
        Self::RetryBackoffMode,
        Self::SettingField,
    ];

    /// Returns the canonical lowercase snake-case spelling of this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SchemaVersion => "schema_version",
            Self::DomainTarget => "domain_target",
            Self::RetryBackoffMode => "retry_backoff_mode",
            Self::SettingField => "setting_field",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this domain (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::SchemaVersion => 2_u8,
            Self::DomainTarget => 3_u8,
            Self::RetryBackoffMode => 4_u8,
            Self::SettingField => 5_u8,
        }
    }

    /// Admits a boundary spelling into [`LaunchdSettingsDomain`] fail-closed.
    pub fn try_from_name(name: &str) -> Result<Self, LaunchdSettingsError> {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(LaunchdSettingsError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary nonzero `u8` wire code into [`LaunchdSettingsDomain`] fail-closed.
    pub fn try_from_wire_code(wire_code: u8) -> Result<Self, LaunchdSettingsError> {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(LaunchdSettingsError::UnknownWireCode {
            domain: Self::Domain,
            wire_code,
        })
    }
}

impl TryFrom<&str> for LaunchdSettingsDomain {
    type Error = LaunchdSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for LaunchdSettingsDomain {
    type Error = LaunchdSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl LaunchdSettingsSchemaVersion {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling of this schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this schema version (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits a boundary spelling into [`LaunchdSettingsSchemaVersion`] fail-closed.
    pub fn try_from_name(name: &str) -> Result<Self, LaunchdSettingsError> {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(LaunchdSettingsError::UnknownIdentifierName {
            domain: LaunchdSettingsDomain::SchemaVersion,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary nonzero `u8` wire code into [`LaunchdSettingsSchemaVersion`] fail-closed.
    pub fn try_from_wire_code(wire_code: u8) -> Result<Self, LaunchdSettingsError> {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(LaunchdSettingsError::UnknownWireCode {
            domain: LaunchdSettingsDomain::SchemaVersion,
            wire_code,
        })
    }
}

impl TryFrom<&str> for LaunchdSettingsSchemaVersion {
    type Error = LaunchdSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for LaunchdSettingsSchemaVersion {
    type Error = LaunchdSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl LaunchdDomainTarget {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::SystemDaemon,
        Self::UserAgent,
        Self::SystemDaemonAndUserAgent,
    ];

    /// Returns the canonical lowercase snake-case spelling of this domain target.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SystemDaemon => "system_daemon",
            Self::UserAgent => "user_agent",
            Self::SystemDaemonAndUserAgent => "system_daemon_and_user_agent",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this domain target (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SystemDaemon => 1_u8,
            Self::UserAgent => 2_u8,
            Self::SystemDaemonAndUserAgent => 3_u8,
        }
    }

    /// Admits a boundary spelling into [`LaunchdDomainTarget`] fail-closed.
    pub fn try_from_name(name: &str) -> Result<Self, LaunchdSettingsError> {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(LaunchdSettingsError::UnknownIdentifierName {
            domain: LaunchdSettingsDomain::DomainTarget,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary nonzero `u8` wire code into [`LaunchdDomainTarget`] fail-closed.
    pub fn try_from_wire_code(wire_code: u8) -> Result<Self, LaunchdSettingsError> {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(LaunchdSettingsError::UnknownWireCode {
            domain: LaunchdSettingsDomain::DomainTarget,
            wire_code,
        })
    }

    /// Maps this `launchd` domain target to its exact [`LifecyclePrivilegeScopeAdmission`].
    #[must_use]
    pub const fn privilege_scope_admission(self) -> LifecyclePrivilegeScopeAdmission {
        match self {
            Self::SystemDaemon => LifecyclePrivilegeScopeAdmission::SystemElevatedOnly,
            Self::UserAgent => LifecyclePrivilegeScopeAdmission::UserPersistentOnly,
            Self::SystemDaemonAndUserAgent => {
                LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent
            }
        }
    }

    /// Returns `true` if and only if this domain target admits `scope`.
    #[must_use]
    pub const fn admits_privilege_scope(self, scope: LifecyclePrivilegeScope) -> bool {
        match (self, scope) {
            (Self::SystemDaemon, LifecyclePrivilegeScope::SystemElevated)
            | (Self::UserAgent, LifecyclePrivilegeScope::UserPersistent)
            | (
                Self::SystemDaemonAndUserAgent,
                LifecyclePrivilegeScope::SystemElevated | LifecyclePrivilegeScope::UserPersistent,
            ) => true,
            (Self::SystemDaemon, LifecyclePrivilegeScope::UserPersistent)
            | (Self::UserAgent, LifecyclePrivilegeScope::SystemElevated) => false,
        }
    }
}

impl TryFrom<&str> for LaunchdDomainTarget {
    type Error = LaunchdSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for LaunchdDomainTarget {
    type Error = LaunchdSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl LaunchdRetryBackoffMode {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::BoundedExponential, Self::Disabled];

    /// Returns the canonical lowercase snake-case spelling of this retry-backoff mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BoundedExponential => "bounded_exponential",
            Self::Disabled => "disabled",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this retry-backoff mode (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BoundedExponential => 1_u8,
            Self::Disabled => 2_u8,
        }
    }

    /// Admits a boundary spelling into [`LaunchdRetryBackoffMode`] fail-closed.
    pub fn try_from_name(name: &str) -> Result<Self, LaunchdSettingsError> {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(LaunchdSettingsError::UnknownIdentifierName {
            domain: LaunchdSettingsDomain::RetryBackoffMode,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary nonzero `u8` wire code into [`LaunchdRetryBackoffMode`] fail-closed.
    pub fn try_from_wire_code(wire_code: u8) -> Result<Self, LaunchdSettingsError> {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(LaunchdSettingsError::UnknownWireCode {
            domain: LaunchdSettingsDomain::RetryBackoffMode,
            wire_code,
        })
    }
}

impl TryFrom<&str> for LaunchdRetryBackoffMode {
    type Error = LaunchdSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for LaunchdRetryBackoffMode {
    type Error = LaunchdSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl LaunchdSettingField {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 11] = [
        Self::SchemaVersion,
        Self::DomainTarget,
        Self::LabelNamespace,
        Self::PlistRoot,
        Self::LockRoot,
        Self::SupervisorDeadlineMillis,
        Self::LockLeaseTtlMillis,
        Self::RetryBackoffMode,
        Self::RetryMaxAttempts,
        Self::RetryInitialBackoffMillis,
        Self::RetryMaxBackoffMillis,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling of this setting field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::DomainTarget => "domain_target",
            Self::LabelNamespace => "label_namespace",
            Self::PlistRoot => "plist_root",
            Self::LockRoot => "lock_root",
            Self::SupervisorDeadlineMillis => "supervisor_deadline_millis",
            Self::LockLeaseTtlMillis => "lock_lease_ttl_millis",
            Self::RetryBackoffMode => "retry_backoff_mode",
            Self::RetryMaxAttempts => "retry_max_attempts",
            Self::RetryInitialBackoffMillis => "retry_initial_backoff_millis",
            Self::RetryMaxBackoffMillis => "retry_max_backoff_millis",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this setting field (`1_u8..=11_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::DomainTarget => 2_u8,
            Self::LabelNamespace => 3_u8,
            Self::PlistRoot => 4_u8,
            Self::LockRoot => 5_u8,
            Self::SupervisorDeadlineMillis => 6_u8,
            Self::LockLeaseTtlMillis => 7_u8,
            Self::RetryBackoffMode => 8_u8,
            Self::RetryMaxAttempts => 9_u8,
            Self::RetryInitialBackoffMillis => 10_u8,
            Self::RetryMaxBackoffMillis => 11_u8,
        }
    }

    /// Admits a boundary JSON key name into [`LaunchdSettingField`] fail-closed.
    pub fn try_from_name(name: &str) -> Result<Self, LaunchdSettingsError> {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(LaunchdSettingsError::UnknownIdentifierName {
            domain: LaunchdSettingsDomain::SettingField,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary nonzero `u8` wire code into [`LaunchdSettingField`] fail-closed.
    pub fn try_from_wire_code(wire_code: u8) -> Result<Self, LaunchdSettingsError> {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(LaunchdSettingsError::UnknownWireCode {
            domain: LaunchdSettingsDomain::SettingField,
            wire_code,
        })
    }
}

impl TryFrom<&str> for LaunchdSettingField {
    type Error = LaunchdSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for LaunchdSettingField {
    type Error = LaunchdSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl fmt::Display for LaunchdSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName { domain, .. } => {
                write!(
                    f,
                    "unrecognized launchd settings identifier name in domain `{}`",
                    domain.name()
                )
            }
            Self::UnknownWireCode { domain, wire_code } => {
                write!(
                    f,
                    "unrecognized launchd settings wire code {wire_code} in domain `{}`",
                    domain.name()
                )
            }
            Self::DocumentExceedsMaximumBytes {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "launchd settings document length {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::MalformedJsonDocument => {
                write!(
                    f,
                    "launchd settings document is invalid UTF-8 or malformed JSON"
                )
            }
            Self::DocumentExceedsMaximumDepth {
                actual_depth,
                max_depth,
            } => write!(
                f,
                "launchd settings JSON nesting depth {actual_depth} exceeds maximum {max_depth}"
            ),
            Self::RootDocumentNotObject => {
                write!(f, "launchd settings JSON root document must be an object")
            }
            Self::DocumentExceedsMaximumKeys {
                actual_keys,
                max_keys,
            } => write!(
                f,
                "launchd settings JSON object has {actual_keys} keys, exceeding maximum {max_keys}"
            ),
            Self::UnknownSettingKey { .. } => {
                write!(
                    f,
                    "launchd settings JSON object contains an unrecognized setting key"
                )
            }
            Self::InvalidFieldType { field } => {
                write!(
                    f,
                    "launchd settings field `{}` has an invalid JSON value type",
                    field.name()
                )
            }
            Self::InvalidLabelNamespace { byte_length } => {
                write!(
                    f,
                    "launchd label_namespace (length {byte_length} bytes) violates reverse-DNS syntax or bounds"
                )
            }
            Self::InvalidPlistRoot { byte_length } => {
                write!(
                    f,
                    "launchd plist_root (length {byte_length} bytes) violates canonical POSIX absolute path rules"
                )
            }
            Self::InvalidLockRoot { byte_length } => {
                write!(
                    f,
                    "launchd lock_root (length {byte_length} bytes) violates canonical POSIX absolute path rules"
                )
            }
            Self::CoincidingPlistAndLockRoots => {
                write!(
                    f,
                    "launchd plist_root and lock_root must not coincide or nest"
                )
            }
            Self::SupervisorDeadlineOutOfBounds {
                supervisor_deadline_millis,
            } => write!(
                f,
                "launchd supervisor_deadline_millis {supervisor_deadline_millis} is out of bounds"
            ),
            Self::LockLeaseTtlOutOfBounds {
                lock_lease_ttl_millis,
            } => write!(
                f,
                "launchd lock_lease_ttl_millis {lock_lease_ttl_millis} is out of bounds"
            ),
            Self::RetryMaxAttemptsOutOfBounds { retry_max_attempts } => {
                write!(
                    f,
                    "launchd retry_max_attempts {retry_max_attempts} exceeds maximum allowed attempts"
                )
            }
            Self::InconsistentRetryModeAndAttempts {
                mode,
                retry_max_attempts,
            } => write!(
                f,
                "launchd retry_backoff_mode `{}` is inconsistent with retry_max_attempts {retry_max_attempts}",
                mode.name()
            ),
            Self::RetryBackoffOutOfBounds {
                field,
                backoff_millis,
            } => write!(
                f,
                "launchd retry backoff field `{}` value {backoff_millis} ms is out of bounds",
                field.name()
            ),
            Self::InvertedRetryBackoffBounds {
                initial_backoff_millis,
                max_backoff_millis,
            } => write!(
                f,
                "launchd retry_initial_backoff_millis {initial_backoff_millis} exceeds retry_max_backoff_millis {max_backoff_millis}"
            ),
            Self::RetryBackoffExceedsSupervisorDeadline {
                max_backoff_millis,
                supervisor_deadline_millis,
            } => write!(
                f,
                "launchd retry_max_backoff_millis {max_backoff_millis} exceeds supervisor_deadline_millis {supervisor_deadline_millis}"
            ),
        }
    }
}

impl Error for LaunchdSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
